<?php

declare(strict_types=1);

namespace Grav\Plugin\GuardHelper\Tests;

use FilesystemIterator;
use Grav\Plugin\GuardHelper\AgentBootstrap;
use Grav\Plugin\GuardHelper\BootstrapException;
use Grav\Plugin\GuardHelper\ReleaseVerifier;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ZipArchive;

/**
 * The browser-only agent bootstrap: it must REFUSE anything the release key
 * did not sign — a forged manifest, a zip that does not match it, a zip from
 * another host, a tree with a file the manifest does not list — and on a
 * genuine release unpack the agent into _guard/ and pair it in-process,
 * producing a code with no shell access (review 2026-10-27, P0-3).
 *
 * The tests sign with their own key, handed to the constructor; production
 * always verifies against ReleaseVerifier's pinned release key.
 */
final class AgentBootstrapTest extends TestCase
{
    /** @var string */
    private $gravRoot;

    /** @var string raw Ed25519 secret key the test releases are signed with */
    private $signingSecret;

    /** @var string raw public half */
    private $signingPublic;

    protected function setUp(): void
    {
        $this->gravRoot = sys_get_temp_dir() . '/guard-helper-' . bin2hex(random_bytes(4));
        mkdir($this->gravRoot, 0777, true);
        $pair = sodium_crypto_sign_keypair();
        $this->signingSecret = sodium_crypto_sign_secretkey($pair);
        $this->signingPublic = sodium_crypto_sign_publickey($pair);
    }

    protected function tearDown(): void
    {
        $this->removeTree($this->gravRoot);
    }

    /**
     * A signed release as the cloud serves it: [descriptor json, zip bytes].
     *
     * @param array<string,string> $files path => contents, under one top dir
     * @param callable|null $alter fn(array $manifest): array, applied before signing
     * @return array{0:string,1:string}
     */
    private function release(array $files, ?callable $alter = null, string $zipUrl = 'https://cloud.test/agent/release/zip?v=9.9.9'): array
    {
        $tree = sys_get_temp_dir() . '/guard-rel-' . bin2hex(random_bytes(4));
        $zipPath = $tree . '.zip';
        $zip = new ZipArchive();
        $zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        foreach ($files as $path => $contents) {
            if (!is_dir(dirname("$tree/$path"))) {
                mkdir(dirname("$tree/$path"), 0777, true);
            }
            file_put_contents("$tree/$path", $contents);
            $zip->addFromString("guard-agent-9.9.9/$path", $contents);
        }
        $zip->close();
        $bytes = (string) file_get_contents($zipPath);
        @unlink($zipPath);

        $manifest = [
            'format' => 1,
            'version' => '9.9.9',
            'channel' => 'stable',
            'created' => '2026-10-27T00:00:00Z',
            'zip_sha256' => hash('sha256', $bytes),
            'files' => ReleaseVerifier::treeHashes($tree),
            'min_replaces' => '1.0.0',
            'rotate_keys' => null,
        ];
        $this->removeTree($tree);
        if ($alter !== null) {
            $manifest = $alter($manifest);
        }
        $signature = sodium_bin2hex(sodium_crypto_sign_detached(ReleaseVerifier::signingString($manifest), $this->signingSecret));

        return [(string) json_encode(['manifest' => $manifest, 'signature' => $signature, 'zip_url' => $zipUrl]), $bytes];
    }

    /** A fetcher serving one descriptor and one zip. */
    private function serving(string $descriptor, string $zip): callable
    {
        return static function (string $url) use ($descriptor, $zip): ?string {
            if (self::endsWith($url, '/agent/release/manifest')) {
                return $descriptor;
            }

            return self::startsWith($url, 'https://cloud.test/agent/release/zip') ? $zip : null;
        };
    }

    private function boot(callable $fetcher, ?string $key = null): AgentBootstrap
    {
        return new AgentBootstrap($this->gravRoot, $fetcher, $key ?? $this->signingPublic);
    }

    private function assertRefused(AgentBootstrap $boot, string $pattern): void
    {
        try {
            $boot->install('https://cloud.test');
            $this->fail('expected the install to be refused');
        } catch (BootstrapException $e) {
            $this->assertMatchesRegularExpression($pattern, $e->getMessage());
        }
        $this->assertDirectoryDoesNotExist($this->gravRoot . '/_guard', 'nothing may be unpacked into place');
        $this->assertSame([], glob($this->gravRoot . '/.guard-install-*') ?: [], 'staging is cleaned up');
    }

    public function testMissingExtensionMessageNamesEachExtensionAndThePackage(): void
    {
        $v = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;

        $one = AgentBootstrap::missingMessage(['pdo_sqlite' => 'stores the agent\'s state']);
        $this->assertStringContainsString("missing the pdo_sqlite (stores the agent's state) extension the Guard Agent needs", $one);
        $this->assertStringContainsString('enable it.', $one);
        $this->assertStringContainsString("sudo apt install php{$v}-sqlite3,", $one);

        $three = AgentBootstrap::missingMessage([
            'sodium' => 'verifies signatures',
            'zip' => 'unpacks the agent',
            'pdo_sqlite' => 'stores the agent\'s state',
        ]);
        $this->assertStringContainsString('sodium (verifies signatures), zip (unpacks the agent) and pdo_sqlite', $three);
        $this->assertStringContainsString('extensions the Guard Agent needs. Ask your host to enable them.', $three);
        // sodium is part of Debian's php-common, so no package is named for it.
        $this->assertStringContainsString("sudo apt install php{$v}-zip php{$v}-sqlite3,", $three);

        $sodium = AgentBootstrap::missingMessage(['sodium' => 'verifies signatures']);
        $this->assertStringNotContainsString('apt install', $sodium);
    }

    public function testRefusesAReleaseTheReleaseKeyDidNotSign(): void
    {
        [$descriptor, $zip] = $this->release(['agent.php' => '<?php // evil']);

        // Production's pinned key, not the test key that signed it.
        $this->assertRefused(new AgentBootstrap($this->gravRoot, $this->serving($descriptor, $zip)), '/not signed by the Guard release key/');
    }

    public function testRefusesAZipThatDoesNotMatchTheSignedHash(): void
    {
        [$descriptor] = $this->release(['agent.php' => '<?php // real']);

        $this->assertRefused($this->boot($this->serving($descriptor, 'this is not the real agent zip')), '/sha256 mismatch/i');
    }

    public function testRefusesAZipServedFromAnotherHost(): void
    {
        [$descriptor, $zip] = $this->release(['agent.php' => '<?php'], null, 'https://evil.test/agent.zip');

        $this->assertRefused($this->boot(static function (string $url) use ($descriptor, $zip): ?string {
            return self::endsWith($url, '/agent/release/manifest') ? $descriptor : $zip;
        }), '/not served from/');
    }

    public function testRefusesATreeThatDoesNotMatchTheSignedManifest(): void
    {
        // Signed, hash-correct zip — but it carries a file the manifest omits.
        [$descriptor, $zip] = $this->release(
            ['agent.php' => '<?php', 'src/autoload.php' => '<?php', 'extra.php' => '<?php // smuggled'],
            static function (array $m): array {
                unset($m['files']['extra.php']);

                return $m;
            }
        );

        $this->assertRefused($this->boot($this->serving($descriptor, $zip)), '/does not match its signed manifest/');
    }

    /**
     * A genuinely signed release below the security floor is refused: the
     * cloud could otherwise install 1.0.3 and use its holes once paired.
     */
    public function testRefusesASignedReleaseBelowTheSecurityFloor(): void
    {
        [$descriptor, $zip] = $this->release(['agent.php' => '<?php'], static function (array $m): array {
            $m['version'] = '1.0.3';

            return $m;
        });

        $this->assertRefused($this->boot($this->serving($descriptor, $zip)), '/older than the minimum secure version 1\.0\.4/');
    }

    /** A redirect from the cloud stops the install, and says what happened. */
    public function testARedirectFromTheCloudStopsTheInstall(): void
    {
        $redirecting = static function (string $url): ?string {
            throw new BootstrapException("Guard Cloud answered $url with a redirect (HTTP 302).");
        };

        $this->assertRefused($this->boot($redirecting), '/with a redirect \(HTTP 302\)/');
        // ...while the version badge just reports "unknown", as for any failure
        $this->assertNull($this->boot($redirecting)->latestAgentVersion('https://cloud.test'));
    }

    /**
     * The default fetcher never follows a redirect, on curl or the stream
     * wrapper: a 3xx is a failure with its own message. It also only speaks
     * https, so an http URL is not even requested.
     */
    public function testTheDefaultFetcherRefusesRedirectsAndPlainHttp(): void
    {
        $refuse = new \ReflectionMethod(AgentBootstrap::class, 'refuseRedirect');
        $refuse->setAccessible(true);
        foreach ([301, 302, 307, 308] as $status) {
            try {
                $refuse->invoke(null, 'https://cloud.test/agent/release/manifest', $status);
                $this->fail("HTTP $status must be refused");
            } catch (BootstrapException $e) {
                $this->assertStringContainsString("redirect (HTTP $status)", $e->getMessage());
            }
        }
        $refuse->invoke(null, 'https://cloud.test/x', 200);

        $get = new \ReflectionMethod(AgentBootstrap::class, 'httpGet');
        $get->setAccessible(true);
        $this->assertNull($get->invoke(null, 'http://127.0.0.1:1/agent/release/manifest'));
        $this->assertNull($get->invoke(null, 'file:///etc/passwd'));

        $src = (string) file_get_contents(__DIR__ . '/../classes/AgentBootstrap.php');
        $this->assertStringContainsString('CURLOPT_FOLLOWLOCATION => false', $src);
        $this->assertStringContainsString("'follow_location' => 0", $src);
        $this->assertStringContainsString('CURLOPT_PROTOCOLS => CURLPROTO_HTTPS', $src);
    }

    public function testMalformedManifestIsRejected(): void
    {
        $fetcher = static function (string $url): ?string { return 'not json'; };
        $this->expectException(BootstrapException::class);
        $this->boot($fetcher)->install('https://cloud.test');
    }

    public function testUnreachableCloudIsRejected(): void
    {
        $fetcher = static function (string $url): ?string { return null; };
        $this->expectException(BootstrapException::class);
        $this->boot($fetcher)->install('https://cloud.test');
    }

    public function testFullInstallAndPair(): void
    {
        $agentSrc = realpath(__DIR__ . '/../../agent');
        if ($agentSrc === false || !is_file($agentSrc . '/agent.php')) {
            $this->markTestSkipped('agent source not available beside the helper repo');
        }
        if (!extension_loaded('sodium') || !extension_loaded('zip')) {
            $this->markTestSkipped('ext-sodium/ext-zip required');
        }

        [$descriptor, $zip] = $this->release($this->agentFiles($agentSrc));
        $boot = $this->boot($this->serving($descriptor, $zip));
        $this->assertFalse($boot->isInstalled());

        $res = $boot->install('https://cloud.test', 'https://example.com/blog/');

        $this->assertMatchesRegularExpression('/^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$/', $res['code']);
        $this->assertSame('/_guard/agent.php', $res['endpoint_path']);
        $this->assertSame(900, $res['ttl']);
        $this->assertNotEmpty($res['key_id']);
        $this->assertTrue($boot->isInstalled());

        // key is PHP-guarded (a direct request would execute → emit nothing)
        $this->assertStringStartsWith('<?php', (string) file_get_contents($this->gravRoot . '/_guard/keys/agent.key.php'));

        // config pins the right grav_root + cloud_url + site_url + a randomized db name
        $cfg = include $this->gravRoot . '/_guard/data/config.php';
        $this->assertSame('https://cloud.test', $cfg['cloud_url']);
        $this->assertSame($this->gravRoot, $cfg['grav_root']);
        $this->assertSame('https://example.com/blog', $cfg['site_url']);
        $this->assertNotEmpty($cfg['db']);
        $this->assertFileExists($this->gravRoot . '/_guard/data/' . $cfg['db']);

        // a second install is refused (don't clobber a paired agent)
        $this->expectException(BootstrapException::class);
        $boot->install('https://cloud.test');
    }

    /**
     * The three states every screen shows: installed but not paired, paired
     * but not reached yet, and connected. Read from the agent's own state.
     */
    public function testConnectionStateFollowsPairingAndDelivery(): void
    {
        $agentSrc = realpath(__DIR__ . '/../../agent');
        if ($agentSrc === false || !is_file($agentSrc . '/agent.php')) {
            $this->markTestSkipped('agent source not available beside the helper repo');
        }

        $empty = new AgentBootstrap($this->gravRoot);
        $this->assertSame('not_installed', $empty->connectionState());
        $this->assertNull($empty->isPaired());

        [$descriptor, $zip] = $this->release($this->agentFiles($agentSrc));
        $boot = $this->boot($this->serving($descriptor, $zip));
        $boot->install('https://cloud.test');
        $this->assertFalse($boot->isPaired());
        $this->assertSame('unpaired', $boot->connectionState(), 'a pairing code alone is not a pairing');

        $cfg = include $this->gravRoot . '/_guard/data/config.php';
        $state = new \GravGuard\Agent\State\StateStore($this->gravRoot . '/_guard/data/' . $cfg['db']);
        $state->set('keyring.cloud.default', str_repeat('ab', 32));
        $this->assertTrue($boot->isPaired());
        $this->assertSame('waiting', $boot->connectionState());

        $state->set('delivery.last_tick_at', (string) time());
        $this->assertSame('connected', $boot->connectionState());

        $state->set('keyring.cloud.default', '');
        $this->assertSame('unpaired', $boot->connectionState(), 'unpaired again after Guard Cloud lets the site go');
    }

    /**
     * Agents installed before 1.0.4 have no site_url, and their bin/pair
     * ignores --site-url. "Show pairing code" (repair) is how they get one:
     * it writes the URL into the existing config and leaves everything else,
     * including the key, alone. A URL already there is not replaced.
     */
    public function testRepairWritesTheSiteUrlIntoAnExistingAgent(): void
    {
        $agentSrc = realpath(__DIR__ . '/../../agent');
        if ($agentSrc === false || !is_file($agentSrc . '/agent.php')) {
            $this->markTestSkipped('agent source not available beside the helper repo');
        }

        [$descriptor, $zip] = $this->release($this->agentFiles($agentSrc));
        $boot = $this->boot($this->serving($descriptor, $zip));
        $boot->install('https://cloud.test');
        $before = include $this->gravRoot . '/_guard/data/config.php';
        $this->assertArrayNotHasKey('site_url', $before, 'an install without a URL, like a pre-1.0.4 agent');
        $key = (string) file_get_contents($this->gravRoot . '/_guard/keys/agent.key.php');

        $res = $boot->repair('https://example.com/');

        $after = include $this->gravRoot . '/_guard/data/config.php';
        $this->assertSame('https://example.com', $after['site_url']);
        $this->assertSame($before, array_diff_key($after, ['site_url' => true]), 'nothing else in the config changes');
        $this->assertSame($key, (string) file_get_contents($this->gravRoot . '/_guard/keys/agent.key.php'));
        $this->assertNotEmpty($res['code']);

        $boot->repair('https://other.example');
        $this->assertSame('https://example.com', (include $this->gravRoot . '/_guard/data/config.php')['site_url']);
    }

    /**
     * Opening the Guard page records the site's address on an agent that
     * has none (installed from the command line without --site-url), with no
     * pairing code, and never replaces one already there.
     */
    public function testOpeningTheGuardPagePinsAMissingSiteUrlOnly(): void
    {
        $boot = $this->installedAgent();

        $this->assertTrue($boot->pinSiteUrl('https://example.com/'));
        $this->assertSame('https://example.com', (include $this->gravRoot . '/_guard/data/config.php')['site_url']);
        $this->assertFalse($boot->pinSiteUrl('https://other.example'));
        $this->assertSame('https://example.com', (include $this->gravRoot . '/_guard/data/config.php')['site_url']);
        $this->assertFalse((new AgentBootstrap($this->gravRoot . '/nowhere'))->pinSiteUrl('https://example.com'));
    }

    /**
     * The permission switches: nothing is on, and nothing can be turned on,
     * until Guard Cloud has offered the scope's key; the switch then approves
     * that key, and turning it off removes it again.
     */
    public function testTheSwitchApprovesOnlyAKeyGuardCloudOffered(): void
    {
        $boot = $this->installedAgent();
        $this->assertSame(['supported' => true, 'enabled' => [], 'offered' => []], $boot->scopes());

        try {
            $boot->setScope('restore', true);
            $this->fail('turned on with no key offered');
        } catch (\Grav\Plugin\GuardHelper\BootstrapException $e) {
            $this->assertStringContainsString('has not sent its key', $e->getMessage());
        }

        $key = bin2hex(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $this->agentState()->set('offer.cloud.restore', $key);
        $this->assertSame(['restore'], $boot->scopes()['offered']);

        $this->assertSame(['restore'], $boot->setScope('restore', true)['enabled']);
        $this->assertSame($key, $this->agentState()->get('keyring.cloud.restore'));

        $this->assertSame([], $boot->setScope('restore', false)['enabled']);
        $this->assertNull($this->agentState()->get('keyring.cloud.restore'));
    }

    /**
     * The status call reads delivery, pairing and the permission switches in
     * one request. They share one open of the agent's state DB, and still see
     * what the agent writes to it meanwhile.
     */
    public function testOneRequestOpensTheStateDbOnce(): void
    {
        $boot = $this->installedAgent();
        $open = new \ReflectionProperty(AgentBootstrap::class, 'stateStores');
        $open->setAccessible(true);
        $this->assertSame([], $open->getValue($boot), 'nothing is opened before it is needed');

        $boot->deliveryStatus();
        $boot->isPaired();
        $boot->connectionState();
        $boot->scopes();
        $handles = $open->getValue($boot);
        $this->assertCount(1, $handles);

        $this->agentState()->set('delivery.last_tick_at', (string) time());
        $this->assertSame('tick', $boot->deliveryStatus()['channel'], 'a write by the agent is seen through the kept handle');
        $boot->scopes();
        $this->assertSame($handles, $open->getValue($boot), 'the same handle served every read');
    }

    public function testAStateDbThatCannotBeOpenedIsNotKept(): void
    {
        $boot = $this->installedAgent();
        $config = include $this->gravRoot . '/_guard/data/config.php';
        $path = $this->gravRoot . '/_guard/data/' . $config['db'];
        $good = file_get_contents($path);
        file_put_contents($path, 'not a database, and long enough to be read as one: ' . str_repeat('x', 200));
        $this->assertNull($boot->isPaired(), 'an unreadable DB is unknown, not unpaired');

        $open = new \ReflectionProperty(AgentBootstrap::class, 'stateStores');
        $open->setAccessible(true);
        $this->assertSame([], $open->getValue($boot), 'a failed open is not remembered');

        file_put_contents($path, $good);
        $this->assertFalse($boot->isPaired(), 'asked again once the file is readable');
    }

    /**
     * A site removed from Guard Cloud and added again, or paired again with
     * an agent that kept its keys: restore is on under the old entry's key,
     * and Guard Cloud now offers its own. The switch shows it off, and
     * turning it on approves the new key.
     */
    public function testAScopeOnUnderAnotherPairingsKeyShowsOff(): void
    {
        $boot = $this->installedAgent();
        $old = bin2hex(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $new = bin2hex(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));
        $this->agentState()->set('keyring.cloud.restore', $old);
        $this->agentState()->set('offer.cloud.restore', $old);
        $this->assertSame(['restore'], $boot->scopes()['enabled'], 'on under the key that was offered');

        $this->agentState()->set('offer.cloud.restore', $new);
        $this->assertSame([], $boot->scopes()['enabled']);
        $this->assertSame(['restore'], $boot->scopes()['offered']);

        $this->assertSame(['restore'], $boot->setScope('restore', true)['enabled']);
        $this->assertSame($new, $this->agentState()->get('keyring.cloud.restore'));
    }

    /**
     * After the site moved to another folder the agent's config still names
     * the old one, so it doesn't know where Grav is; after a domain change it
     * calls the old address. Fix agent settings points it at this Grav and
     * the address in use, and leaves the key and the rest of the config.
     */
    public function testFixSettingsPointsTheAgentAtThisGravAndAddress(): void
    {
        $boot = $this->installedAgent();
        mkdir($this->gravRoot . '/system', 0777, true);
        file_put_contents($this->gravRoot . '/system/defines.php', "<?php\ndefine('GRAV_VERSION', '1.7.52');\n");
        $file = $this->gravRoot . '/_guard/data/config.php';
        $config = include $file;
        $config['grav_root'] = '/home/old/public_html';
        $config['site_url'] = 'https://old.example';
        file_put_contents($file, '<?php return ' . var_export($config, true) . ";\n");
        $key = (string) file_get_contents($this->gravRoot . '/_guard/keys/agent.key.php');

        $before = $boot->agentSettings('https://new.example/');
        $this->assertFalse($before['root_ok']);
        $this->assertFalse($before['url_ok']);
        $this->assertSame('/home/old/public_html', $before['grav_root']);
        $this->assertSame(realpath($this->gravRoot), $before['expected_root']);
        $this->assertSame('https://new.example', $before['expected_url']);

        $after = $boot->fixSettings('https://new.example/');

        $this->assertTrue($after['root_ok']);
        $this->assertTrue($after['url_ok']);
        $written = include $file;
        $this->assertSame(realpath($this->gravRoot), $written['grav_root']);
        $this->assertSame('https://new.example', $written['site_url']);
        $this->assertSame(array_diff_key($config, ['grav_root' => 1, 'site_url' => 1]), array_diff_key($written, ['grav_root' => 1, 'site_url' => 1]));
        $this->assertSame($key, (string) file_get_contents($this->gravRoot . '/_guard/keys/agent.key.php'));
    }

    /**
     * A site built in Docker and copied to a host with open_basedir: the
     * agent's config names /var/www/html, outside the allowed paths. Looking
     * at it made PHP warn, which Grav turns into "An unexpected error
     * occurred.", so the Guard page never loaded to offer the fix.
     *
     * @runInSeparateProcess
     */
    public function testAFolderOutsideOpenBasedirReadsAsMovedWithoutAWarning(): void
    {
        $boot = $this->installedAgent();
        $file = $this->gravRoot . '/_guard/data/config.php';
        $config = include $file;
        $config['grav_root'] = '/var/www/html';
        file_put_contents($file, '<?php return ' . var_export($config, true) . ";\n");

        $temp = sys_get_temp_dir();
        ini_set('open_basedir', implode(PATH_SEPARATOR, array_unique([$temp, (string) realpath($temp), dirname(__DIR__)])));

        $settings = $boot->agentSettings('https://acletta.example/');

        $this->assertNotNull($settings);
        $this->assertSame('/var/www/html', $settings['grav_root']);
        $this->assertFalse($settings['root_ok']);
        $this->assertSame(realpath($this->gravRoot), $settings['expected_root']);
    }

    public function testFixSettingsKeepsAnAddressItCannotUse(): void
    {
        $boot = $this->installedAgent();
        mkdir($this->gravRoot . '/system', 0777, true);
        file_put_contents($this->gravRoot . '/system/defines.php', "<?php\n");
        $boot->pinSiteUrl('https://example.com');

        $boot->fixSettings('not a url');

        $this->assertSame('https://example.com', (include $this->gravRoot . '/_guard/data/config.php')['site_url']);
    }

    public function testFixSettingsNeedsAnAgentAndAGravFolder(): void
    {
        try {
            (new AgentBootstrap($this->gravRoot))->fixSettings('https://example.com');
            $this->fail('fixed an agent that is not installed');
        } catch (\Grav\Plugin\GuardHelper\BootstrapException $e) {
            $this->assertStringContainsString('not installed', $e->getMessage());
        }

        $boot = $this->installedAgent();
        $this->expectException(\Grav\Plugin\GuardHelper\BootstrapException::class);
        $this->expectExceptionMessage('does not look like the Grav folder');
        $boot->fixSettings('https://example.com');
    }

    public function testTheSwitchRefusesAnUnknownScope(): void
    {
        $boot = $this->installedAgent();
        $this->expectException(\Grav\Plugin\GuardHelper\BootstrapException::class);
        $boot->setScope('default', true);
    }

    private function installedAgent(): AgentBootstrap
    {
        $agentSrc = realpath(__DIR__ . '/../../agent');
        if ($agentSrc === false || !is_file($agentSrc . '/agent.php')) {
            $this->markTestSkipped('agent source not available beside the helper repo');
        }
        [$descriptor, $zip] = $this->release($this->agentFiles($agentSrc));
        $boot = $this->boot($this->serving($descriptor, $zip));
        $boot->install('https://cloud.test');

        return $boot;
    }

    private function agentState(): \GravGuard\Agent\State\StateStore
    {
        $config = include $this->gravRoot . '/_guard/data/config.php';

        return new \GravGuard\Agent\State\StateStore($this->gravRoot . '/_guard/data/' . $config['db']);
    }

    /**
     * The agent sends the scheduler webhook's token over https only, so a
     * site paired while it was on http has to be able to move. That is the
     * one change re-pairing makes to a recorded address: same host, port and
     * path, http to https. Never the other way, and never another host.
     */
    public function testRepairMovesARecordedHttpAddressToHttpsAndNothingElse(): void
    {
        $agentSrc = realpath(__DIR__ . '/../../agent');
        if ($agentSrc === false || !is_file($agentSrc . '/agent.php')) {
            $this->markTestSkipped('agent source not available beside the helper repo');
        }

        [$descriptor, $zip] = $this->release($this->agentFiles($agentSrc));
        $boot = $this->boot($this->serving($descriptor, $zip));
        $boot->install('https://cloud.test', 'http://example.com/blog');
        $config = function (): array { return include $this->gravRoot . '/_guard/data/config.php'; };
        $this->assertSame('http://example.com/blog', $config()['site_url']);

        $boot->repair('https://evil.example/blog');
        $this->assertSame('http://example.com/blog', $config()['site_url'], 'another host is not taken');

        $boot->repair('https://example.com/other');
        $this->assertSame('http://example.com/blog', $config()['site_url'], 'another path is not taken');

        $boot->repair('https://example.com/BLOG');
        $this->assertSame('http://example.com/blog', $config()['site_url'], 'a path that differs only in case is another path');

        $boot->repair('https://Example.com/blog/');
        $this->assertSame('https://Example.com/blog', $config()['site_url']);

        $boot->repair('http://example.com/blog');
        $this->assertSame('https://Example.com/blog', $config()['site_url'], 'never back to http');
    }

    /** @dataProvider httpsUpgrades */
    public function testHttpsUpgradeComparison(string $current, string $offered, bool $expected): void
    {
        $method = new \ReflectionMethod(AgentBootstrap::class, 'isHttpsUpgrade');
        $method->setAccessible(true);

        $this->assertSame($expected, $method->invoke(null, $current, $offered));
    }

    /** @return array<string,array{string,string,bool}> */
    public static function httpsUpgrades(): array
    {
        return [
            'same address' => ['http://example.com/blog', 'https://example.com/blog', true],
            'scheme and host in other case' => ['http://example.com/blog', 'HTTPS://EXAMPLE.com/blog', true],
            'no path' => ['http://example.com', 'https://example.com', true],
            'same explicit port' => ['http://example.com:8080/blog', 'https://example.com:8080/blog', true],
            'path in another case' => ['http://example.com/blog', 'https://example.com/BLOG', false],
            'another path' => ['http://example.com/blog', 'https://example.com/other', false],
            'another host' => ['http://example.com/blog', 'https://evil.example/blog', false],
            'port added' => ['http://example.com/blog', 'https://example.com:8443/blog', false],
            'port dropped' => ['http://example.com:8080/blog', 'https://example.com/blog', false],
            'another port' => ['http://example.com:8080/blog', 'https://example.com:8443/blog', false],
            'back to http' => ['https://example.com/blog', 'http://example.com/blog', false],
            'query added' => ['http://example.com/blog', 'https://example.com/blog?x=1', false],
        ];
    }

    /** @return array<string,string> the files an install needs, relative to the agent root */
    private function agentFiles(string $agentSrc): array
    {
        $files = [
            'agent.php' => (string) file_get_contents($agentSrc . '/agent.php'),
            'tick.php' => (string) file_get_contents($agentSrc . '/tick.php'),
        ];
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($agentSrc . '/src', FilesystemIterator::SKIP_DOTS)
        );
        foreach ($it as $file) {
            if ($file->isFile()) {
                $files[substr($file->getPathname(), strlen($agentSrc) + 1)] = (string) file_get_contents($file->getPathname());
            }
        }

        return $files;
    }

    /** The version people need when something misbehaves, read from the agent itself. */
    public function testReportsTheInstalledAgentVersion(): void
    {
        $boot = new AgentBootstrap($this->gravRoot);
        $this->assertNull($boot->agentVersion(), 'nothing installed yet');

        mkdir($this->gravRoot . '/_guard/src', 0777, true);
        file_put_contents(
            $this->gravRoot . '/_guard/src/Version.php',
            "<?php\nfinal class Version { public const VERSION = '0.1.34-dev'; }\n"
        );

        $this->assertSame('0.1.34-dev', $boot->agentVersion());
    }

    /** Write a release tree under _guard/releases and point `current` at it. */
    private function stageRelease(string $version, string $pointer): void
    {
        $dir = $this->gravRoot . '/_guard/releases/v' . $version;
        mkdir($dir . '/src', 0777, true);
        file_put_contents(
            $dir . '/src/Version.php',
            "<?php\nfinal class Version { public const VERSION = '$version'; }\n"
        );
        file_put_contents($this->gravRoot . '/_guard/current.pointer', $pointer);
    }

    /** The flat tree, as a freshly installed agent leaves it. */
    private function stageBootstrap(string $version = '0.1.34-dev'): void
    {
        mkdir($this->gravRoot . '/_guard/src', 0777, true);
        file_put_contents(
            $this->gravRoot . '/_guard/src/Version.php',
            "<?php\nfinal class Version { public const VERSION = '$version'; }\n"
        );
    }

    /**
     * After a self-update the flat src/ is only the bootstrap — the live agent
     * lives in releases/vX.Y.Z. Reading the flat tree reports the version the
     * site was INSTALLED with forever after, which is the one number this
     * screen exists to answer.
     */
    public function testReportsTheRunningReleaseNotTheBootstrap(): void
    {
        $this->stageBootstrap();
        $this->stageRelease('1.0.0', 'releases/v1.0.0');

        $this->assertSame('1.0.0', (new AgentBootstrap($this->gravRoot))->agentVersion());
    }

    /**
     * The pointer is a writable file that decides which code runs, so it gets
     * the same containment boot.php applies. One that escapes, or names a
     * directory that is not there, falls back to the bootstrap rather than
     * reading whatever it aimed at.
     */
    public function testARogueOrDanglingPointerFallsBackToTheFlatTree(): void
    {
        $this->stageBootstrap();
        // Somewhere an attacker would like it to look, staged so that the only
        // thing stopping the read is the containment check itself.
        mkdir($this->gravRoot . '/evil/src', 0777, true);
        file_put_contents(
            $this->gravRoot . '/evil/src/Version.php',
            "<?php\nfinal class Version { public const VERSION = '9.9.9'; }\n"
        );

        $boot = new AgentBootstrap($this->gravRoot);
        foreach (['releases/../../evil', '/etc', '../evil', 'releases/v2.0.0', ''] as $pointer) {
            file_put_contents($this->gravRoot . '/_guard/current.pointer', $pointer);
            $this->assertSame('0.1.34-dev', $boot->agentVersion(), "pointer: $pointer");
        }
    }

    /**
     * A cloud we cannot reach must report "unknown", never "current" — the
     * whole point of the badge is to be trusted when it says nothing is wrong.
     */
    public function testUnknownLatestIsNotTreatedAsUpToDate(): void
    {
        $this->assertNull($this->boot(static function (string $u): ?string { return null; })->latestAgentVersion('https://cloud.test'));
        $this->assertNull($this->boot(static function (string $u): ?string { return 'not json'; })->latestAgentVersion('https://cloud.test'));
        $this->assertNull($this->boot(static function (string $u): ?string { return '{"version":"9.9.9"}'; })->latestAgentVersion('https://cloud.test'));

        // a version nobody signed is not "latest" either
        [$descriptor] = $this->release(['agent.php' => '<?php']);
        $unsigned = new AgentBootstrap($this->gravRoot, static function (string $u) use ($descriptor): ?string { return $descriptor; });
        $this->assertNull($unsigned->latestAgentVersion('https://cloud.test'));
    }

    public function testReadsTheLatestVersionFromTheSignedDescriptor(): void
    {
        [$descriptor] = $this->release(['agent.php' => '<?php']);
        $seen = null;
        $boot = $this->boot(static function (string $url) use (&$seen, $descriptor): ?string {
            $seen = $url;

            return $descriptor;
        });

        $this->assertSame('9.9.9', $boot->latestAgentVersion('https://cloud.test/'));
        $this->assertSame(
            'https://cloud.test/agent/release/manifest',
            $seen,
            'the same descriptor a fresh install verifies, so "latest" means what a new install gets'
        );
    }

    /**
     * The Guard page draws from what is stored and asks Guard Cloud only
     * afterwards; the answer is kept for hours, a failure for minutes, and
     * the lookup itself is short (a black-holed cloud used to hold the page
     * for a minute).
     */
    public function testTheLatestVersionIsAskedOnceAndKept(): void
    {
        [$descriptor] = $this->release(['agent.php' => '<?php']);
        $calls = [];
        $boot = $this->boot(static function (string $url, int $timeout = 0, int $connect = 0) use (&$calls, $descriptor): ?string {
            $calls[] = [$url, $timeout, $connect];

            return $descriptor;
        });
        $now = 1800000000;
        $cache = new \Grav\Plugin\GuardHelper\LookupCache($this->gravRoot . '/cache', static function () use (&$now): int {
            return $now;
        });

        $this->assertSame(['checked' => false, 'version' => null, 'checked_at' => null], $boot->knownLatestAgentVersion('https://cloud.test', $cache));
        $this->assertSame([], $calls, 'reading what is known never asks');

        $this->assertSame('9.9.9', $boot->checkLatestAgentVersion('https://cloud.test', $cache)['version']);
        $this->assertCount(1, $calls);
        $this->assertLessThanOrEqual(5, $calls[0][1], 'the lookup has a short total timeout');
        $this->assertLessThanOrEqual(3, $calls[0][2], 'and a short connect timeout');

        $now += AgentBootstrap::LATEST_TTL - 1;
        $this->assertSame('9.9.9', $boot->knownLatestAgentVersion('https://cloud.test', $cache)['version']);
        $this->assertSame('9.9.9', $boot->checkLatestAgentVersion('https://cloud.test', $cache)['version']);
        $this->assertCount(1, $calls, 'a fresh answer is not asked again');

        $now += 1;
        $this->assertFalse($boot->knownLatestAgentVersion('https://cloud.test', $cache)['checked']);
        $boot->checkLatestAgentVersion('https://cloud.test', $cache);
        $this->assertCount(2, $calls);

        // a different cloud is a different answer
        $this->assertFalse($boot->knownLatestAgentVersion('https://other.test', $cache)['checked']);
    }

    public function testAFailedLatestLookupIsKeptBrieflyAsUnknown(): void
    {
        $calls = 0;
        $boot = $this->boot(static function (string $url) use (&$calls): ?string {
            $calls++;

            return null;
        });
        $now = 1800000000;
        $cache = new \Grav\Plugin\GuardHelper\LookupCache($this->gravRoot . '/cache', static function () use (&$now): int {
            return $now;
        });

        $this->assertSame(['checked' => true, 'version' => null, 'checked_at' => $now], $boot->checkLatestAgentVersion('https://cloud.test', $cache));
        $now += AgentBootstrap::LATEST_FAILURE_TTL - 1;
        $boot->checkLatestAgentVersion('https://cloud.test', $cache);
        $this->assertSame(1, $calls, 'a dead cloud is not asked on every page load');
        $this->assertLessThan(AgentBootstrap::LATEST_TTL, AgentBootstrap::LATEST_FAILURE_TTL);

        $now += 1;
        $boot->checkLatestAgentVersion('https://cloud.test', $cache);
        $this->assertSame(2, $calls, 'and is asked again soon after');
    }

    /** Only the release zip gets the long timeout. */
    public function testOnlyTheReleaseDownloadGetsTheLongTimeout(): void
    {
        [$descriptor, $zip] = $this->release(['agent.php' => '<?php']);
        $timeouts = [];
        $boot = $this->boot(static function (string $url, int $timeout = 0, int $connect = 0) use (&$timeouts, $descriptor, $zip): ?string {
            $timeouts[self::endsWith($url, '/manifest') ? 'manifest' : 'zip'] = [$timeout, $connect];

            return self::endsWith($url, '/manifest') ? $descriptor : $zip;
        });
        try {
            $boot->install('https://cloud.test');
        } catch (BootstrapException $e) {
            // the toy release has no agent classes to pair with; the fetches are what is under test
        }

        $this->assertSame(60, $timeouts['zip'][0]);
        $this->assertLessThan(60, $timeouts['manifest'][0]);
        $this->assertLessThanOrEqual(5, $timeouts['zip'][1]);
        $this->assertLessThanOrEqual(5, $timeouts['manifest'][1]);
    }

    private function removeTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($items as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($dir);
    }

    // str_ends_with()/str_starts_with() are PHP 8; the plugin and its tests run on 7.4.
    private static function endsWith(string $haystack, string $needle): bool
    {
        return $needle === '' || substr($haystack, -strlen($needle)) === $needle;
    }

    private static function startsWith(string $haystack, string $needle): bool
    {
        return strncmp($haystack, $needle, strlen($needle)) === 0;
    }
}
