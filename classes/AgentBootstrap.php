<?php

declare(strict_types=1);

namespace Grav\Plugin\GuardHelper;

use GravGuard\Agent\Support\CronProbe;
use ZipArchive;

/**
 * Browser-only Guard Agent installer — the primary on-ramp for users with no
 * shell (the CLI installer/gi.php is the secondary, advanced path). Mirrors
 * what gi.php does, but runs inside Grav and pairs IN-PROCESS so it needs no
 * proc_open / crontab:
 *
 *   1. fetch the signed release descriptor (<cloud>/agent/release/manifest —
 *      the one the agent's self-update reads) and verify its Ed25519
 *      signature against the release key pinned in ReleaseVerifier
 *   2. download the zip from the same cloud and check it against the signed
 *      manifest's sha256 — refuse on any mismatch
 *   3. unpack into a staging dir, verify every file against the signed
 *      manifest, and only then move it into <grav-root>/_guard/ (the only
 *      reliably-writable spot)
 *   4. generate the keypair + pin grav_root/cloud_url/site_url + start a
 *      pairing window, driving the agent's own KeyStorage/PairingManager
 *      classes directly
 *
 * The secrets land PHP-guarded (KeyStorage / DirGuard handle that). Returns the
 * single-use pairing code for the user to enter in Guard Cloud → Add Site.
 *
 * Needing no crontab to INSTALL is not the same as needing none to run: the
 * agent's per-minute tick is the only thing that collects queued work, so a
 * site installed this way takes no scheduled backups until someone schedules
 * one. cronStatus() reports that, and the setup screen shows it.
 *
 * Zero runtime composer deps: the agent's classes come from the unpacked
 * release's own autoloader; this class is require()d by the plugin directly.
 */
final class AgentBootstrap
{
    /** How long the newest agent version is kept once Guard Cloud has answered. */
    public const LATEST_TTL = 21600;
    /** How long a failed "what is the newest agent?" lookup is kept before asking again. */
    public const LATEST_FAILURE_TTL = 300;

    /**
     * Seconds a lookup may take (connect, then total). A version badge is not
     * worth more than this, and a black-holed cloud used to hold the whole
     * Guard page for a minute.
     */
    private const LOOKUP_CONNECT_TIMEOUT = 3;
    private const LOOKUP_TIMEOUT = 5;
    /** The release descriptor during install: small, but the install depends on it. */
    private const DESCRIPTOR_TIMEOUT = 15;
    /** The release zip: the one fetch allowed the long timeout. */
    private const DOWNLOAD_TIMEOUT = 60;
    private const CONNECT_TIMEOUT = 5;

    /** @var string */
    private $gravRoot;
    /** @var string */
    private $guardDir;
    /**
     * GET a URL → body, or null on failure. Called with the URL, the total
     * timeout and the connect timeout, in seconds.
     *
     * @var callable(string, int, int):?string
     */
    private $fetcher;
    /** @var string raw Ed25519 key releases must be signed with */
    private $releaseKey;
    /**
     * The agent's state DB handles opened so far, by path. A screen reads
     * several keys and the permission switches in one request; opening the
     * SQLite file for each one repeated its setup work six or seven times.
     *
     * @var array<string,object>
     */
    private $stateStores = [];

    /**
     * @param string|null $releasePublicKey raw key; only tests pass one (they
     *   cannot sign with the real release key). Production always verifies
     *   against ReleaseVerifier's pinned key.
     */
    public function __construct(string $gravRoot, ?callable $fetcher = null, ?string $releasePublicKey = null)
    {
        $this->gravRoot = rtrim($gravRoot, '/');
        $this->guardDir = $this->gravRoot . '/_guard';
        $this->fetcher = $fetcher ?? [self::class, 'httpGet'];
        $this->releaseKey = $releasePublicKey ?? ReleaseVerifier::pinnedKey();
    }

    /** The agent is installed when its entry point + (guarded) key exist. */
    public function isInstalled(): bool
    {
        return is_file($this->guardDir . '/agent.php')
            && is_file($this->guardDir . '/keys/agent.key.php');
    }

    /** The agent's public endpoint path, relative to the site root. */
    public function endpointPath(): string
    {
        return '/_guard/agent.php';
    }

    /**
     * Whether this site can run the agent's per-minute tick, and whether it is.
     *
     * Installing in the browser needs no crontab, which is the whole point of
     * this path — but it also means nothing sets one up, and until now nothing
     * mentioned that. The tick is the only thing that collects queued work, so
     * a site without one takes no scheduled backups and applies no scheduled
     * updates while looking perfectly healthy. The setup screen has to say so,
     * and offer the line for anyone who does have a cron manager.
     *
     * @return array{can_spawn:bool, crontab:bool, installed:bool, line:string, reason:string}|null
     *   null before the agent is unpacked, when there is nothing to ask
     */
    public function cronStatus(): ?array
    {
        $autoload = $this->activeAutoload();
        if ($autoload === null) {
            return null;
        }
        require_once $autoload;

        if (!class_exists(CronProbe::class)) {
            // An agent released before the probe existed. Not knowing is
            // different from knowing there is no cron, so say nothing.
            return null;
        }

        return CronProbe::inspect($this->guardDir);
    }

    /**
     * Which agent is RUNNING here, read straight from its own source.
     *
     * Once a self-update has happened the flat tree is no longer the live
     * agent: the update stages a verified release into releases/vX.Y.Z/ and
     * points `current` at it, leaving the original src/ in place as the
     * bootstrap. Reading src/Version.php alone therefore reports the version
     * the site was INSTALLED with forever after — the one number this screen
     * exists to answer, answered wrong. Resolve the pointer the same way
     * boot.php does, and only fall back to the flat tree when there is none.
     *
     * Deliberately a file read rather than an autoload + class constant: this
     * runs on every page render, and an agent too old or too broken to
     * autoload should still report its version rather than take the screen
     * down with it.
     */
    public function agentVersion(): ?string
    {
        foreach ([$this->liveReleaseDir(), $this->guardDir] as $dir) {
            if ($dir === null) {
                continue;
            }
            $file = $dir . '/src/Version.php';
            if (!is_file($file)) {
                continue;
            }
            $src = (string) @file_get_contents($file);
            if (preg_match("/VERSION\\s*=\\s*'([^']+)'/", $src, $m)) {
                return $m[1];
            }
        }

        return null;
    }

    /**
     * The autoloader of the release the agent is running, the only one this
     * class ever registers. Resolved by SchedulerWebhook::resolveAgentAutoload()
     * (the `current` link or `current.pointer`, contained in _guard/, else the
     * flat tree), so the scheduler check, the cron probe and the state reader
     * all load the same classes. Registering the flat tree's loader here while
     * the check used a self-updated release's would let the superseded copy
     * of a class win.
     */
    private function activeAutoload(): ?string
    {
        return SchedulerWebhook::resolveAgentAutoload($this->gravRoot);
    }

    /**
     * The release directory `current` points at, or null when the agent has
     * never self-updated (the flat tree is then the live release).
     *
     * The pointer is attacker-relevant — it is a writable file that decides
     * which code the agent runs — so it gets the same containment boot.php
     * applies: a home-relative path under releases/ and nothing else.
     */
    private function liveReleaseDir(): ?string
    {
        $link = $this->guardDir . '/current';
        $pointer = null;
        if (is_link($link)) {
            $pointer = (string) @readlink($link);
        } elseif (is_file($this->guardDir . '/current.pointer')) {
            $pointer = trim((string) @file_get_contents($this->guardDir . '/current.pointer'));
        }
        if ($pointer === null || $pointer === '' || strpos($pointer, 'releases/') !== 0) {
            return null;
        }
        if (strpos($pointer, "\0") !== false || strpos($pointer, '\\') !== false
            || in_array('..', explode('/', $pointer), true)) {
            return null;
        }

        $dir = $this->guardDir . '/' . $pointer;

        return is_dir($dir) ? $dir : null;
    }

    /**
     * The newest agent the cloud is offering, from the same signed descriptor
     * install() verifies — so "latest" here means exactly what a fresh install
     * gets, and only a version the release key actually signed.
     *
     * Null on any failure. An unreachable cloud must not turn into a claim
     * that the agent is current, nor into an error on a page whose job is to
     * report health. Asks with a short timeout: see LOOKUP_TIMEOUT.
     */
    public function latestAgentVersion(string $cloudUrl): ?string
    {
        $descriptor = $this->descriptor(rtrim($cloudUrl, '/'));
        if ($descriptor === null
            || ReleaseVerifier::problem($descriptor['manifest'], $descriptor['signature'], $this->releaseKey) !== null) {
            return null;
        }

        return (string) $descriptor['manifest']['version'];
    }

    /**
     * What is already known about the newest agent, without asking anyone.
     * This is what a screen draws with.
     *
     * @return array{checked:bool, version:?string, checked_at:?int} `checked`
     *   false means nothing fresh is stored, so the caller should ask
     *   (checkLatestAgentVersion) after drawing; `version` null with
     *   `checked` true means Guard Cloud was asked recently and gave no answer
     */
    public function knownLatestAgentVersion(string $cloudUrl, LookupCache $cache): array
    {
        $entry = $cache->get(self::latestKey($cloudUrl));
        if ($entry === null) {
            return ['checked' => false, 'version' => null, 'checked_at' => null];
        }
        $version = ($entry['ok'] && is_string($entry['value']) && $entry['value'] !== '') ? $entry['value'] : null;

        return ['checked' => true, 'version' => $version, 'checked_at' => $entry['at']];
    }

    /**
     * The newest agent, asking Guard Cloud only when nothing fresh is stored,
     * and storing the answer either way: a version for LATEST_TTL, a failure
     * for LATEST_FAILURE_TTL. Bounded by the lookup timeout, and meant to be
     * called after the screen has drawn, never on the way to drawing it.
     *
     * @param bool $force ask even when an answer is stored
     * @return array{checked:bool, version:?string, checked_at:?int}
     */
    public function checkLatestAgentVersion(string $cloudUrl, LookupCache $cache, bool $force = false): array
    {
        if (!$force) {
            $known = $this->knownLatestAgentVersion($cloudUrl, $cache);
            if ($known['checked']) {
                return $known;
            }
        }

        $version = $this->latestAgentVersion($cloudUrl);
        $cache->put(
            self::latestKey($cloudUrl),
            $version !== null,
            $version,
            $version !== null ? self::LATEST_TTL : self::LATEST_FAILURE_TTL
        );

        return $this->knownLatestAgentVersion($cloudUrl, $cache);
    }

    private static function latestKey(string $cloudUrl): string
    {
        return 'latest-agent|' . rtrim($cloudUrl, '/');
    }

    /**
     * The signed release descriptor: {manifest, signature, zip_url}, fetched
     * with the short lookup timeout.
     *
     * @return array{manifest:mixed, signature:mixed, zip_url:mixed}|null
     */
    private function descriptor(string $cloud): ?array
    {
        try {
            $json = ($this->fetcher)($cloud . '/agent/release/manifest', self::LOOKUP_TIMEOUT, self::LOOKUP_CONNECT_TIMEOUT);
        } catch (BootstrapException $e) {
            return null;
        }
        if ($json === null) {
            return null;
        }
        $descriptor = json_decode($json, true);
        if (!is_array($descriptor) || !isset($descriptor['manifest'], $descriptor['signature'], $descriptor['zip_url'])) {
            return null;
        }

        return $descriptor;
    }

    /**
     * Has Guard Cloud actually reached this site, and how recently?
     *
     * This is the question the setup screen should lead with. Whether a
     * crontab entry exists is a detail of HOW work arrives; whether work
     * arrives at all is the thing the user cares about, and it is answerable
     * because the agent stamps every verified inbound command (push) and every
     * completed mailbox poll (pull).
     *
     * `reachable` is deliberately "has it ever happened", not "recently".
     * Pushes are work-driven, so a perfectly healthy site with nothing to do
     * can go days without one, and a freshness threshold would turn that into
     * a false alarm. The timestamps are returned so the screen can say when,
     * and the caller can draw its own conclusions.
     *
     * @return array{reachable:bool, channel:?string, last_push_at:?int, last_tick_at:?int}|null
     *   null before the agent is installed, when there is nothing to ask
     */
    public function deliveryStatus(): ?array
    {
        if (!$this->isInstalled()) {
            return null;
        }

        $push = $this->stateInt('delivery.last_push_at');
        $tick = $this->stateInt('delivery.last_tick_at');
        if ($push === null && $tick === null) {
            return ['reachable' => false, 'channel' => null, 'last_push_at' => null, 'last_tick_at' => null];
        }

        return [
            'reachable' => true,
            // Whichever channel spoke to us most recently is the one carrying
            // this site's work today.
            'channel' => ($tick ?? 0) >= ($push ?? 0) ? 'tick' : 'push',
            'last_push_at' => $push,
            'last_tick_at' => $tick,
        ];
    }

    /**
     * Has this agent been paired with Guard Cloud? True once Guard Cloud has
     * claimed a pairing code (the agent then holds the cloud's key).
     *
     * @return bool|null null when it can't be told (no agent, or its state
     *   can't be read)
     */
    public function isPaired(): ?bool
    {
        if (!$this->isInstalled()) {
            return null;
        }
        $key = $this->stateValue('keyring.cloud.default');

        return $key === false ? null : ($key !== null && $key !== '');
    }

    /**
     * Where this site stands with Guard Cloud, in the three states every
     * screen shows the same way:
     *
     *   not_installed — no agent yet
     *   unpaired      — installed, but no pairing code has been entered in
     *                   Guard Cloud (also when pairing can't be read and Guard
     *                   Cloud has never reached the site)
     *   waiting       — paired, but Guard Cloud hasn't reached the site yet
     *   connected     — paired, and Guard Cloud has reached the site
     */
    public function connectionState(): string
    {
        if (!$this->isInstalled()) {
            return 'not_installed';
        }
        $paired = $this->isPaired();
        $reached = (bool) ($this->deliveryStatus()['reachable'] ?? false);
        if ($paired === false || ($paired === null && !$reached)) {
            return 'unpaired';
        }

        return $reached ? 'connected' : 'waiting';
    }

    /**
     * Read one key from the agent's state DB.
     *
     * The DB has a randomized filename (so it stays unfetchable even where
     * .htaccess is ignored), recorded in the PHP-guarded data/config.php —
     * so resolve it the same way the agent's own entry points do rather than
     * guessing at a path.
     */
    private function stateInt(string $key): ?int
    {
        $value = $this->stateValue($key);

        return ($value === null || $value === false || $value === '') ? null : (int) $value;
    }

    /**
     * @return string|null|false the stored value (null when not set), or
     *   false when the state DB can't be read at all
     */
    private function stateValue(string $key)
    {
        $autoload = $this->activeAutoload();
        if ($autoload === null) {
            return false;
        }
        require_once $autoload;
        if (!class_exists(\GravGuard\Agent\State\StateStore::class)) {
            return false;
        }

        $config = @include $this->guardDir . '/data/config.php';
        $db = (is_array($config) && !empty($config['db'])) ? (string)$config['db'] : 'agent.db';
        $path = $this->guardDir . '/data/' . $db;
        if (!is_file($path)) {
            return false;
        }

        try {
            $value = $this->stateStore(\GravGuard\Agent\State\StateStore::class, $path)->get($key);
        } catch (\Throwable $e) {
            // A locked or unreadable state DB is not worth failing the page
            // over — the screen just shows "not seen yet".
            return false;
        }

        return $value === null ? null : (string) $value;
    }

    /**
     * The agent's state DB at $path, opened on first use and kept for the
     * rest of this object's life. A failed open is not kept, so the next call
     * tries again.
     *
     * @throws \Throwable when the DB cannot be opened
     */
    private function stateStore(string $class, string $path): object
    {
        if (!isset($this->stateStores[$path])) {
            $this->stateStores[$path] = new $class($path);
        }

        return $this->stateStores[$path];
    }

    /**
     * The PHP extensions the agent needs that this server's PHP lacks, keyed
     * by extension name, each with what the agent uses it for. They ship with
     * PHP and are on nearly every host, but some distributions package them
     * separately (Ubuntu's stock PHP has no SQLite until php8.x-sqlite3 is
     * installed), and without this check the first sign was PDO's bare
     * "could not find driver" halfway through pairing.
     *
     * @param bool $forInstall false for re-pairing an installed agent, which
     *   needs no unzipping
     * @return array<string,string>
     */
    public static function missingExtensions(bool $forInstall = true): array
    {
        $need = [
            'sodium'     => 'verifies signatures',
            'zip'        => 'unpacks the agent',
            'pdo_sqlite' => 'stores the agent\'s state',
        ];
        if (!$forInstall) {
            unset($need['zip']);
        }

        $missing = [];
        foreach ($need as $ext => $why) {
            if (!extension_loaded($ext)) {
                $missing[$ext] = $why;
            }
        }

        return $missing;
    }

    /**
     * One sentence naming each missing extension, what it is for, and, for
     * the ones Debian and Ubuntu package separately, the package to install.
     *
     * @param array<string,string> $missing from missingExtensions()
     */
    public static function missingMessage(array $missing): string
    {
        $parts = [];
        foreach ($missing as $ext => $why) {
            $parts[] = $ext . ' (' . $why . ')';
        }
        $list = count($parts) > 1
            ? implode(', ', array_slice($parts, 0, -1)) . ' and ' . end($parts)
            : $parts[0];
        $plural = count($parts) > 1;

        $message = 'This server\'s PHP ' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION
            . ' is missing the ' . $list . ' extension' . ($plural ? 's' : '')
            . ' the Guard Agent needs. Ask your host to enable ' . ($plural ? 'them' : 'it') . '.';

        // sodium is built into Debian's php-common, so only these two have
        // a package of their own.
        $packages = ['pdo_sqlite' => 'sqlite3', 'zip' => 'zip'];
        $apt = [];
        foreach (array_keys($missing) as $ext) {
            if (isset($packages[$ext])) {
                $apt[] = 'php' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '-' . $packages[$ext];
            }
        }
        if ($apt !== []) {
            $message .= ' On Ubuntu or Debian: sudo apt install ' . implode(' ', $apt)
                . ', then restart PHP-FPM or the web server.';
        }

        return $message;
    }

    /**
     * Download, verify, unpack, and pair. Returns:
     *   ['code' => '…', 'key_id' => '…', 'endpoint_path' => '/_guard/agent.php', 'ttl' => 900]
     *
     * @param string|null $siteUrl the site's own base URL as Grav sees it,
     *   pinned in the agent's config so no signed command can point the
     *   agent's self-calls (health probe, scheduler webhook) anywhere else
     * @return array<string,mixed>
     */
    public function install(string $cloudUrl, ?string $siteUrl = null): array
    {
        $missing = self::missingExtensions();
        if ($missing !== []) {
            throw new BootstrapException(self::missingMessage($missing));
        }
        if ($this->isInstalled()) {
            throw new BootstrapException('The Guard Agent is already installed at _guard/.');
        }
        if (!is_dir($this->gravRoot) || !is_writable($this->gravRoot)) {
            throw new BootstrapException('The Grav root is not writable — cannot install the agent here.');
        }

        $cloud = rtrim($cloudUrl, '/');
        [$zip, $manifest] = $this->download($cloud);
        $this->unpack($zip, $manifest);

        return $this->pair($cloud, $siteUrl);
    }

    /**
     * Fetch the signed descriptor, verify it, then fetch the zip and check it
     * against the signed hash. Returns [zip bytes, verified manifest].
     *
     * @return array{0:string, 1:array<string,mixed>}
     */
    private function download(string $cloud): array
    {
        $json = ($this->fetcher)($cloud . '/agent/release/manifest', self::DESCRIPTOR_TIMEOUT, self::CONNECT_TIMEOUT);
        if ($json === null) {
            throw new BootstrapException("Couldn't reach the release service at $cloud.");
        }
        $descriptor = json_decode($json, true);
        if (!is_array($descriptor) || !isset($descriptor['manifest'], $descriptor['signature'], $descriptor['zip_url'])) {
            throw new BootstrapException('The release manifest is malformed.');
        }
        $problem = ReleaseVerifier::problem($descriptor['manifest'], $descriptor['signature'], $this->releaseKey);
        if ($problem !== null) {
            throw new BootstrapException($problem);
        }
        $manifest = $descriptor['manifest'];

        // The zip comes from the cloud that served the descriptor, nowhere else.
        $zipUrl = (string) $descriptor['zip_url'];
        if (self::origin($zipUrl) !== self::origin($cloud)) {
            throw new BootstrapException("The agent release is not served from $cloud — refusing to install it.");
        }
        $zip = ($this->fetcher)($zipUrl, self::DOWNLOAD_TIMEOUT, self::CONNECT_TIMEOUT);
        if ($zip === null) {
            throw new BootstrapException('The agent download failed.');
        }
        if (!hash_equals((string) $manifest['zip_sha256'], hash('sha256', $zip))) {
            throw new BootstrapException('Agent sha256 mismatch — refusing to install a tampered release.');
        }

        return [$zip, $manifest];
    }

    private static function origin(string $url): string
    {
        $p = (array) parse_url($url);

        return strtolower(($p['scheme'] ?? '') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : ''));
    }

    /**
     * Unpack into a staging dir, verify every file against the signed
     * manifest, then move the release into _guard/.
     *
     * @param array<string,mixed> $manifest verified
     */
    private function unpack(string $zipBytes, array $manifest): void
    {
        // install() only runs when the agent isn't installed, so anything in
        // _guard is leftover from a failed attempt. Start clean — otherwise a
        // retry leaves the old files in place and the release lands nested in
        // its own subdir (the flatten below only fires for a single entry),
        // so the stale autoloader keeps loading.
        if (is_dir($this->guardDir)) {
            self::rmrf($this->guardDir);
        }
        $staging = $this->gravRoot . '/.guard-install-' . bin2hex(random_bytes(4));
        $tmp = $staging . '.zip';
        if (!mkdir($staging, 0700) || file_put_contents($tmp, $zipBytes) === false) {
            @unlink($tmp);
            throw new BootstrapException('Could not write the release archive.');
        }

        $archive = new ZipArchive();
        if ($archive->open($tmp) !== true || !$archive->extractTo($staging)) {
            @unlink($tmp);
            self::rmrf($staging);
            throw new BootstrapException('Could not unpack the agent release.');
        }
        $archive->close();
        @unlink($tmp);

        // Release zips have a single top-level dir; that dir is the release.
        $entries = array_values(array_diff(scandir($staging) ?: [], ['.', '..']));
        $root = (count($entries) === 1 && is_dir($staging . '/' . $entries[0])) ? $staging . '/' . $entries[0] : $staging;

        // Every file, against the signed manifest: modified, missing and extra
        // files all fail, exactly as the agent's self-update checks.
        $expected = $manifest['files'];
        ksort($expected, SORT_STRING);
        if (ReleaseVerifier::treeHashes($root) !== $expected) {
            self::rmrf($staging);
            throw new BootstrapException('The unpacked release does not match its signed manifest — refusing to install it.');
        }
        if (!rename($root, $this->guardDir)) {
            self::rmrf($staging);
            throw new BootstrapException('Could not create the _guard directory.');
        }
        if (is_dir($staging)) {
            self::rmrf($staging);
        }
        @chmod($this->guardDir, 0755);

        // ZipArchive::extractTo does not carry unix permission bits across, so
        // the bin/ helpers land non-executable and `_guard/bin/pair` fails as a
        // bare command — which is exactly what a customer gets told to run when
        // their pairing code expires.
        foreach (glob($this->guardDir . '/bin/*') ?: [] as $binFile) {
            if (is_file($binFile)) {
                @chmod($binFile, 0755);
            }
        }

        if (!is_file($this->guardDir . '/agent.php') || !is_file($this->guardDir . '/src/autoload.php')) {
            throw new BootstrapException('The unpacked release is missing expected files.');
        }
    }

    /** Recursively delete a directory and its contents. */
    private static function rmrf(string $dir): void
    {
        foreach (array_diff(scandir($dir) ?: [], ['.', '..']) as $item) {
            $path = $dir . '/' . $item;
            is_dir($path) && !is_link($path) ? self::rmrf($path) : @unlink($path);
        }
        @rmdir($dir);
    }

    /**
     * In-process pairing — drives the agent's own classes (loaded from the
     * unpacked release) so no subprocess is needed. Pins grav_root + cloud_url
     * in the PHP-guarded config and starts a single-use pairing window.
     *
     * @return array<string,mixed>
     */
    private function pair(string $cloud, ?string $siteUrl = null): array
    {
        [$keyClass, $guardClass, $stateClass, $pairClass] = $this->loadAgentClasses();

        $dataDir = $this->guardDir . '/data';
        if (!is_dir($dataDir) && !mkdir($dataDir, 0700, true) && !is_dir($dataDir)) {
            throw new BootstrapException('Could not create the agent data directory.');
        }
        $guardClass::apply($dataDir);

        $storage = new $keyClass($this->guardDir . '/keys/agent.key.php');
        $agentKey = $storage->exists() ? $storage->load() : $storage->generate();

        // Same guarded config.php that bin/pair writes (kept in sync).
        $config = [
            'cloud_url' => $cloud,
            'grav_root' => $this->gravRoot,
            'db' => 'agent-' . bin2hex(random_bytes(8)) . '.db',
        ];
        $site = self::siteUrl($siteUrl);
        if ($site !== null) {
            $config['site_url'] = $site;
        }
        file_put_contents(
            $dataDir . '/config.php',
            "<?php /* Guard Agent config — pinned host-side; do not expose. */ return "
                . var_export($config, true) . ";\n"
        );

        return $this->beginPairing($dataDir, $config, $agentKey, $stateClass, $pairClass);
    }

    /**
     * A base URL worth pinning: absolute http(s), no credentials, query or
     * fragment, no trailing slash. Null otherwise. Guard Cloud never sets
     * this URL; without it the agent's scheduler webhook fallback stays off.
     */
    private static function siteUrl(?string $url): ?string
    {
        if ($url === null) {
            return null;
        }
        $p = parse_url(trim($url));
        if (!is_array($p) || !isset($p['scheme'], $p['host'])
            || !in_array(strtolower($p['scheme']), ['http', 'https'], true)
            || isset($p['user']) || isset($p['pass']) || isset($p['query']) || isset($p['fragment'])) {
            return null;
        }

        return rtrim(trim($url), '/');
    }

    /**
     * The same address moved to https: the only change "Show pairing code"
     * makes to a site URL already recorded. The agent sends the scheduler
     * webhook's token over https only, so a site paired while it was still on
     * http needs this to use the webhook at all. Any other difference (host,
     * port, path) is left alone, since the URL Grav reports comes from the
     * request.
     */
    private static function isHttpsUpgrade(string $current, string $offered): bool
    {
        $a = parse_url($current);
        $b = parse_url($offered);
        if (!is_array($a) || !is_array($b)) {
            return false;
        }
        if (strtolower((string) ($a['scheme'] ?? '')) !== 'http' || strtolower((string) ($b['scheme'] ?? '')) !== 'https') {
            return false;
        }
        if (!isset($a['host'], $b['host']) || strtolower($a['host']) !== strtolower($b['host'])) {
            return false;
        }

        // Scheme and host are case-insensitive; the path is not (/blog and
        // /BLOG are different places), and a port has to be the same one or
        // absent from both.
        return ($a['port'] ?? null) === ($b['port'] ?? null)
            && rtrim((string) ($a['path'] ?? ''), '/') === rtrim((string) ($b['path'] ?? ''), '/')
            && ($a['query'] ?? null) === ($b['query'] ?? null)
            && ($a['fragment'] ?? null) === ($b['fragment'] ?? null)
            && ($a['user'] ?? null) === ($b['user'] ?? null)
            && ($a['pass'] ?? null) === ($b['pass'] ?? null);
    }

    /**
     * Start a FRESH pairing window on an already-installed agent, reusing its
     * existing key + config. The original code is single-use, so this is how a
     * super-admin gets a new one to enter in Guard Cloud (e.g. they navigated
     * away before pairing, or it expired).
     *
     * It is also how an agent installed before 1.0.4 gets its site URL: those
     * agents have none in their config, and their bin/pair predates
     * --site-url. Opening a pairing window does not touch an existing
     * pairing, so on a paired site the code can simply be ignored.
     *
     * @param string|null $siteUrl pinned into the config when it has none yet
     *   (agents installed before the Helper recorded it), or when it is the
     *   recorded address moved from http to https
     * @return array<string,mixed>
     */
    public function repair(?string $siteUrl = null): array
    {
        if (!$this->isInstalled()) {
            throw new BootstrapException('The Guard Agent is not installed yet — set it up first.');
        }
        $missing = self::missingExtensions(false);
        if ($missing !== []) {
            throw new BootstrapException(self::missingMessage($missing));
        }

        [$keyClass, , $stateClass, $pairClass] = $this->loadAgentClasses();

        $dataDir = $this->guardDir . '/data';
        $configFile = $dataDir . '/config.php';
        if (!is_file($configFile)) {
            throw new BootstrapException('The agent configuration is missing — re-run setup.');
        }
        $config = require $configFile;
        if (!is_array($config) || !isset($config['db'])) {
            throw new BootstrapException('The agent configuration is unreadable — re-run setup.');
        }
        $this->writeSiteUrl($configFile, $config, $siteUrl);

        $agentKey = (new $keyClass($this->guardDir . '/keys/agent.key.php'))->load();

        return $this->beginPairing($dataDir, $config, $agentKey, $stateClass, $pairClass);
    }

    /**
     * Record the site's own base URL in the agent's config when it has none
     * (or upgrade http to https), the same rule re-pairing follows. Called
     * when a super-admin opens the Guard page, so an agent installed from the
     * command line without --site-url learns its address with no extra step.
     * Never replaces an address that is already set.
     *
     * @return bool true when the config was written
     */
    public function pinSiteUrl(?string $siteUrl): bool
    {
        if (!$this->isInstalled()) {
            return false;
        }
        $configFile = $this->guardDir . '/data/config.php';
        $config = is_file($configFile) ? @include $configFile : null;
        if (!is_array($config) || !isset($config['db'])) {
            return false;
        }

        return $this->writeSiteUrl($configFile, $config, $siteUrl);
    }

    /** @param array<string,mixed> $config */
    private function writeSiteUrl(string $configFile, array $config, ?string $siteUrl): bool
    {
        $site = self::siteUrl($siteUrl);
        if ($site === null || (isset($config['site_url']) && !self::isHttpsUpgrade((string) $config['site_url'], $site))) {
            return false;
        }
        $config['site_url'] = $site;

        return file_put_contents(
            $configFile,
            "<?php /* Guard Agent config — pinned host-side; do not expose. */ return "
                . var_export($config, true) . ";\n"
        ) !== false;
    }

    /**
     * The two settings the agent takes from the site itself, compared with
     * what this Grav knows: the Grav folder it manages (data/config.php
     * `grav_root`) and the site's address (`site_url`). After a site moves
     * to another folder the agent no longer knows where Grav is, and after a
     * domain change it calls the old address; fixSettings() puts both right
     * without a shell.
     *
     * @param string|null $siteUrl the address the admin is using now
     * @return array{grav_root:?string, site_url:?string, expected_root:string, expected_url:?string, root_ok:bool, url_ok:bool}|null
     *   null when there is no agent, or its config can't be read
     */
    public function agentSettings(?string $siteUrl): ?array
    {
        $config = $this->readConfig();
        if ($config === null) {
            return null;
        }
        $root = isset($config['grav_root']) && is_string($config['grav_root']) && $config['grav_root'] !== '' ? $config['grav_root'] : null;
        $url = isset($config['site_url']) && is_string($config['site_url']) && $config['site_url'] !== '' ? $config['site_url'] : null;
        $expectedRoot = $this->realGravRoot();
        $expectedUrl = self::siteUrl($siteUrl);
        $realRoot = $root !== null ? self::realDir($root) : false;

        return [
            'grav_root' => $root,
            'site_url' => $url,
            'expected_root' => $expectedRoot,
            'expected_url' => $expectedUrl,
            'root_ok' => $realRoot !== false && $realRoot === $expectedRoot,
            // An address the agent doesn't have yet is filled in on its own
            // (pinSiteUrl()); one it has that differs is for the admin to fix.
            'url_ok' => $expectedUrl === null || $url === null || rtrim($url, '/') === $expectedUrl,
        ];
    }

    /**
     * The real path of a folder the agent's config names, or false when it
     * isn't a folder this PHP can see. The folder can be one from another
     * machine: a site built in Docker at /var/www/html and then copied to its
     * host with _guard in it. Under open_basedir PHP warns about any path
     * outside the allowed ones, and Grav turns that warning into an error
     * that stops the Guard page loading, so such a path is never touched.
     *
     * @return string|false
     */
    private static function realDir(string $path)
    {
        $allowed = (string) ini_get('open_basedir');
        if ($allowed !== '' && $path[0] === '/') {
            $inside = false;
            foreach (explode(PATH_SEPARATOR, $allowed) as $base) {
                $base = trim($base);
                if ($base !== '' && $base[0] === '/' && strpos($path, $base) === 0) {
                    $inside = true;
                    break;
                }
            }
            if (!$inside) {
                return false;
            }
        }

        return @is_dir($path) ? @realpath($path) : false;
    }

    /**
     * Point the agent at this Grav and at the address the admin is using:
     * the repair for an agent that lost track of Grav after the site moved
     * folders, or still calls an old domain. Only ever run behind the site's
     * own super-admin login, never from Guard Cloud. The agent's key, its
     * pairing and the rest of its config are left as they are.
     *
     * @param string|null $siteUrl the address the admin is using now; left
     *   alone when it isn't a usable absolute URL
     * @return array{grav_root:?string, site_url:?string, expected_root:string, expected_url:?string, root_ok:bool, url_ok:bool}
     * @throws BootstrapException
     */
    public function fixSettings(?string $siteUrl): array
    {
        if (!$this->isInstalled()) {
            throw new BootstrapException('The Guard Agent is not installed yet — set it up first.');
        }
        $config = $this->readConfig();
        if ($config === null) {
            throw new BootstrapException('The agent configuration is unreadable. Delete the _guard folder and set the agent up again.');
        }
        $root = $this->realGravRoot();
        if (!is_file($root . '/system/defines.php')) {
            throw new BootstrapException('This does not look like the Grav folder (no system/defines.php), so the agent was left as it is.');
        }
        $config['grav_root'] = $root;
        $site = self::siteUrl($siteUrl);
        if ($site !== null) {
            $config['site_url'] = $site;
        }
        if (!$this->writeConfig($config)) {
            throw new BootstrapException('Could not save the agent configuration. Check that _guard/data is writable by the web server.');
        }

        return $this->agentSettings($siteUrl) ?? [];
    }

    /** This Grav's folder, symlinks resolved, as the agent's config stores it. */
    private function realGravRoot(): string
    {
        $real = realpath($this->gravRoot);

        return $real !== false ? $real : $this->gravRoot;
    }

    /** @return array<string,mixed>|null the agent's data/config.php, or null when missing or unreadable */
    private function readConfig(): ?array
    {
        if (!$this->isInstalled()) {
            return null;
        }
        $file = $this->guardDir . '/data/config.php';
        $config = is_file($file) ? @include $file : null;

        return is_array($config) && !empty($config['db']) ? $config : null;
    }

    /** @param array<string,mixed> $config */
    private function writeConfig(array $config): bool
    {
        $file = $this->guardDir . '/data/config.php';
        $ok = file_put_contents(
            $file,
            "<?php /* Guard Agent config — pinned host-side; do not expose. */ return "
                . var_export($config, true) . ";\n"
        ) !== false;
        if ($ok && function_exists('opcache_invalidate')) {
            // The agent includes this file on every request; a cached copy
            // would keep the old folder until opcache noticed.
            @opcache_invalidate($file, true);
        }

        return $ok;
    }

    /** The scoped permissions a switch can turn on, in the order the page lists them. */
    public const SCOPES = ['restore', 'rescue', 'sso'];

    /**
     * The scoped permissions (remote restore, rescue, one-click login) as
     * the agent holds them. `offered` is a scope Guard Cloud has sent its key
     * for, which the switch approves; nothing is trusted until then.
     * `supported` is false on an agent too old to keep offers (before 1.0.17).
     *
     * @return array{supported:bool, enabled:list<string>, offered:list<string>}|null null when not installed or unreadable
     */
    public function scopes(): ?array
    {
        if (!$this->isInstalled()) {
            return null;
        }
        try {
            $manager = $this->pairingManager();
        } catch (\Throwable $e) {
            return null;
        }
        if (!method_exists($manager, 'scopeState')) {
            return ['supported' => false, 'enabled' => array_values($manager->enabledScopes()), 'offered' => []];
        }
        $state = $manager->scopeState();
        // A scope on under a key other than the one Guard Cloud now offers
        // was approved for an earlier pairing (the site removed and added
        // again, or paired again with an agent that kept its keys). Guard
        // Cloud signs with the new key, so for it the scope is off: show it
        // off, and the switch approves the new key.
        $offered = $manager->offeredScopes();
        $enabled = array_values(array_filter($state['enabled'], function ($scope) use ($offered): bool {
            $current = $this->stateValue('keyring.cloud.' . $scope);

            return !isset($offered[$scope]) || !is_string($current) || hash_equals((string) $offered[$scope], $current);
        }));

        return ['supported' => true, 'enabled' => $enabled, 'offered' => array_values($state['offered'])];
    }

    /**
     * Turn a scoped permission on (approving the key Guard Cloud offered) or
     * off. This is the host-side consent the plan requires: it only runs
     * behind the site's own super-admin login, never from a cloud command.
     *
     * @return array{supported:bool, enabled:list<string>, offered:list<string>}
     * @throws BootstrapException
     */
    public function setScope(string $scope, bool $on): array
    {
        if (!in_array($scope, self::SCOPES, true)) {
            throw new BootstrapException('Unknown permission.');
        }
        if (!$this->isInstalled()) {
            throw new BootstrapException('The Guard Agent is not installed yet — set it up first.');
        }
        $manager = $this->pairingManager();
        if ($on) {
            if (!method_exists($manager, 'approveOffer')) {
                throw new BootstrapException('This needs Guard Agent 1.0.17 or newer. Update the agent from Guard Cloud, then try again.');
            }
            if (!isset($manager->offeredScopes()[$scope])) {
                throw new BootstrapException('Guard Cloud has not sent its key for this yet. It arrives within a minute or two of the agent checking in; reload this page shortly.');
            }
            $manager->approveOffer($scope);
        } else {
            $manager->disableScope($scope);
        }

        return $this->scopes() ?? ['supported' => true, 'enabled' => [], 'offered' => []];
    }

    /** The agent's own PairingManager over its state DB, built the way its entry points build it. */
    private function pairingManager(): object
    {
        [$keyClass, , $stateClass, $pairClass] = $this->loadAgentClasses();
        $config = @include $this->guardDir . '/data/config.php';
        if (!is_array($config) || empty($config['db'])) {
            throw new BootstrapException('The agent configuration is unreadable — re-run setup.');
        }
        $agentKey = (new $keyClass($this->guardDir . '/keys/agent.key.php'))->load();

        return new $pairClass($this->stateStore($stateClass, $this->guardDir . '/data/' . $config['db']), $agentKey);
    }

    /**
     * Load the agent classes this installer drives from the unpacked release,
     * failing clearly if the release predates one of them.
     *
     * @return array{0:string,1:string,2:string,3:string} [KeyStorage, DirGuard, StateStore, PairingManager]
     */
    private function loadAgentClasses(): array
    {
        $autoload = $this->activeAutoload();
        if ($autoload === null) {
            throw new BootstrapException('The unpacked release is missing expected files.');
        }
        require_once $autoload;

        $classes = [
            '\\GravGuard\\Agent\\Crypto\\KeyStorage',
            '\\GravGuard\\Agent\\Install\\DirGuard',
            '\\GravGuard\\Agent\\State\\StateStore',
            '\\GravGuard\\Agent\\Pairing\\PairingManager',
        ];
        foreach ($classes as $needed) {
            if (!class_exists($needed)) {
                throw new BootstrapException(
                    'The downloaded agent release is out of date or incompatible with this installer (missing '
                    . ltrim($needed, '\\') . '). Try again later, or update the Guard Helper plugin.'
                );
            }
        }

        return $classes;
    }

    /**
     * @param array<string,mixed> $config
     * @return array<string,mixed>
     */
    private function beginPairing(string $dataDir, array $config, object $agentKey, string $stateClass, string $pairClass): array
    {
        $manager = new $pairClass(new $stateClass($dataDir . '/' . $config['db']), $agentKey);

        return [
            'code' => $manager->begin(),
            'key_id' => $agentKey->keyId,
            'endpoint_path' => $this->endpointPath(),
            'ttl' => $pairClass::CODE_TTL,
        ];
    }

    /**
     * Default fetcher: a plain HTTPS GET. Returns the body, or null on any
     * failure.
     *
     * Redirects are never followed, on either path. The descriptor and the
     * zip both come from the configured cloud, and a redirect from it — to
     * http://127.0.0.1:…, say — would make this site request whatever the
     * cloud names, inside its own network, before any signature has been
     * checked. A 3xx is a failure with its own message, so a mistyped cloud
     * URL (http, or www vs apex) is easy to spot.
     *
     * @param int $timeout the whole request, in seconds
     * @param int $connectTimeout just the connection, in seconds (curl only;
     *   the stream wrapper applies $timeout to both)
     * @throws BootstrapException when the cloud answers with a redirect
     */
    private static function httpGet(string $url, int $timeout = self::DOWNLOAD_TIMEOUT, int $connectTimeout = self::CONNECT_TIMEOUT): ?string
    {
        if (strtolower((string) parse_url($url, PHP_URL_SCHEME)) !== 'https') {
            return null;
        }

        if (extension_loaded('curl')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_CONNECTTIMEOUT => $connectTimeout,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
            ]);
            $body = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            self::refuseRedirect($url, $status);

            return ($body !== false && $status >= 200 && $status < 300) ? (string) $body : null;
        }

        $ctx = stream_context_create([
            'http' => ['follow_location' => 0, 'timeout' => $timeout, 'ignore_errors' => true],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $body = @file_get_contents($url, false, $ctx);
        $status = 0;
        foreach ($http_response_header ?? [] as $header) {
            if (preg_match('#^HTTP/\S+\s+(\d+)#', $header, $m)) {
                $status = (int) $m[1];
            }
        }
        self::refuseRedirect($url, $status);

        return ($body !== false && $status >= 200 && $status < 300) ? $body : null;
    }

    /** @throws BootstrapException on a 3xx */
    private static function refuseRedirect(string $url, int $status): void
    {
        if ($status >= 300 && $status < 400) {
            throw new BootstrapException(
                "Guard Cloud answered $url with a redirect (HTTP $status). The installer does not follow redirects — "
                . 'check that the Guard Cloud URL in the plugin settings is exact (https, and the right host).'
            );
        }
    }
}
