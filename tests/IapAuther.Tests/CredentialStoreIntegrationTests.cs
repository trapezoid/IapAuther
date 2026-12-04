using System.Diagnostics;
using System.Runtime.Versioning;
using IapAuther.Auth;

namespace IapAuther.Tests;

public sealed class CredentialStoreIntegrationTests : IDisposable
{
    private readonly string _tempDir;

    public CredentialStoreIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"iap-auther-os-int-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    private static bool RequireOsStoreTests =>
        string.Equals(Environment.GetEnvironmentVariable("IAP_AUTHER_REQUIRE_OS_STORE_TESTS"), "true", StringComparison.OrdinalIgnoreCase);

    [Fact]
    public async Task NativeOsCredentialStore_RoundTripUpdateDeleteAndMigrate_WhenAvailable()
    {
        var runId = Guid.NewGuid().ToString("N");
        var clientA = $"iap-auther-test-client-a-{runId}.apps.googleusercontent.com";
        var clientB = $"iap-auther-test-client-b-{runId}.apps.googleusercontent.com";

        var platformStore = RefreshTokenStore.CreatePlatformOsStore();
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() || OperatingSystem.IsLinux())
        {
            Assert.NotNull(platformStore);
            var expectedBackend = OperatingSystem.IsWindows()
                ? "windows-credential-manager"
                : OperatingSystem.IsMacOS()
                    ? "macos-keychain"
                    : "linux-secret-service";
            Assert.Equal(expectedBackend, platformStore!.BackendName);
            await ExerciseBackendAndCoordinatorAsync(
                platformStore,
                $"iap-auther-ci-default-a-{runId}.apps.googleusercontent.com",
                $"iap-auther-ci-default-b-{runId}.apps.googleusercontent.com",
                requireAvailable: OperatingSystem.IsWindows() || RequireOsStoreTests);
        }

        if (OperatingSystem.IsWindows())
        {
            var backend = new WindowsCredentialStore(targetPrefix: $"iap-auther-test-{runId}");
            var otherBackend = new WindowsCredentialStore(targetPrefix: $"iap-auther-test-other-{runId}");
            await ExerciseBackendAndCoordinatorAsync(backend, clientA, clientB, requireAvailable: true, otherBackend);
            return;
        }

        if (OperatingSystem.IsMacOS())
        {
            var serviceName = $"iap-auther-test-{runId}";
            var defaultBackend = new MacOSKeychainStore(serviceName: serviceName);
            var defaultOther = new MacOSKeychainStore(serviceName: $"{serviceName}-other");
            await ExerciseBackendAndCoordinatorAsync(defaultBackend, clientA, clientB, requireAvailable: RequireOsStoreTests, defaultOther);
            await VerifyMacOSKeychainCrossProcessAccessAsync(
                serviceName: $"{serviceName}-acl",
                clientId: clientA,
                keychainPath: null,
                requireAvailable: RequireOsStoreTests);

            var explicitKeychain = Environment.GetEnvironmentVariable("IAP_AUTHER_TEST_MACOS_KEYCHAIN");
            if (!string.IsNullOrWhiteSpace(explicitKeychain))
            {
                var explicitBackend = new MacOSKeychainStore(serviceName: $"{serviceName}-explicit", keychainPath: explicitKeychain);
                var explicitOther = new MacOSKeychainStore(serviceName: $"{serviceName}-explicit-other", keychainPath: explicitKeychain);
                await ExerciseBackendAndCoordinatorAsync(explicitBackend, clientA, clientB, requireAvailable: true, explicitOther);
                await VerifyMacOSKeychainCrossProcessAccessAsync(
                    serviceName: $"{serviceName}-explicit-acl",
                    clientId: clientA,
                    keychainPath: explicitKeychain,
                    requireAvailable: true);
            }

            // Verify missing explicit keychain cleanly reports unavailability without prompting.
            IRefreshTokenStore missingKeychain = new MacOSKeychainStore(
                serviceName: serviceName,
                keychainPath: Path.Combine(_tempDir, "nonexistent.keychain-db"));
            await Assert.ThrowsAsync<CredentialStoreUnavailableException>(() => missingKeychain.LoadAsync(clientA).AsTask());
            return;
        }

        if (OperatingSystem.IsLinux())
        {
            var backend = new LinuxSecretServiceStore(serviceName: $"iap-auther-test-{runId}");
            var otherBackend = new LinuxSecretServiceStore(serviceName: $"iap-auther-test-other-{runId}");
            await ExerciseBackendAndCoordinatorAsync(backend, clientA, clientB, requireAvailable: RequireOsStoreTests, otherBackend);
        }
    }

    private async Task ExerciseBackendAndCoordinatorAsync(
        IRefreshTokenStore backend,
        string clientA,
        string clientB,
        bool requireAvailable,
        IRefreshTokenStore? isolatedOtherServiceStore = null)
    {
        const string otherClient = "iap-auther-other-client";
        try
        {
            // Verify initial missing state.
            Assert.Null(await backend.LoadAsync(clientA));

            // Save & load.
            await backend.SaveAsync(clientA, "rt-initial");
            await backend.SaveAsync(clientB, "rt-second-client");
            Assert.Equal("rt-initial", await backend.LoadAsync(clientA));
            Assert.Equal("rt-second-client", await backend.LoadAsync(clientB));

            // Update existing item (including multi-byte UTF-8).
            await backend.SaveAsync(clientA, "rt-rotated-日本語");
            Assert.Equal("rt-rotated-日本語", await backend.LoadAsync(clientA));

            // Delete and verify missing again.
            Assert.True(await backend.DeleteAsync(clientA));
            Assert.False(await backend.DeleteAsync(clientA));
            Assert.Null(await backend.LoadAsync(clientA));
            Assert.Equal("rt-second-client", await backend.LoadAsync(clientB));

            // Exercise RefreshTokenStore Auto migration + cleanup against the real OS backend.
            var fileStore = new FileRefreshTokenStore(_tempDir);
            await fileStore.SaveAsync(clientA, "legacy-file-rt");
            var coordinator = new RefreshTokenStore(TokenStoreMode.Auto, backend, fileStore);
            Assert.Equal("legacy-file-rt", await coordinator.LoadAsync(clientA));
            Assert.False(File.Exists(fileStore.GetTokenPath(clientA)));
            Assert.Equal("legacy-file-rt", await backend.LoadAsync(clientA));

            // Exercise RefreshTokenStore Os mode.
            var strictCoordinator = new RefreshTokenStore(TokenStoreMode.Os, backend, fileStore);
            await strictCoordinator.SaveAsync(clientA, "strict-os-rt");
            Assert.Equal("strict-os-rt", await strictCoordinator.LoadAsync(clientA));
            Assert.True(await strictCoordinator.DeleteAsync(clientA));
            Assert.Null(await strictCoordinator.LoadAsync(clientA));

            // Exercise ClearAsync only on isolated test-scoped stores (never on shared default platform service).
            if (isolatedOtherServiceStore is not null)
            {
                await backend.SaveAsync(clientA, "rt-clear-1");
                await backend.SaveAsync(clientB, "rt-clear-2");
                await fileStore.SaveAsync("legacy-clear-only", "rt-legacy");
                await isolatedOtherServiceStore.SaveAsync(otherClient, "rt-other-service");

                var clearResult = await coordinator.ClearDetailedAsync();
                Assert.Equal(3, clearResult.DeletedCount);
                Assert.Equal(2, clearResult.OsDeletedCount);
                Assert.Equal(1, clearResult.FileDeletedCount);
                Assert.Null(await backend.LoadAsync(clientA));
                Assert.Null(await backend.LoadAsync(clientB));
                Assert.Null(await fileStore.LoadAsync("legacy-clear-only"));
                Assert.Equal("rt-other-service", await isolatedOtherServiceStore.LoadAsync(otherClient));
                Assert.Equal(0, await backend.ClearAsync());
            }
        }
        catch (CredentialStoreUnavailableException) when (!requireAvailable)
        {
            // Local environment does not have an unlocked OS credential store daemon/session.
            // GitHub Actions matrix workflow sets IAP_AUTHER_REQUIRE_OS_STORE_TESTS=true to enforce execution.
        }
        finally
        {
            try
            {
                await backend.DeleteAsync(clientA);
                await backend.DeleteAsync(clientB);
                if (isolatedOtherServiceStore is not null)
                {
                    await isolatedOtherServiceStore.DeleteAsync(otherClient);
                }
            }
            catch
            {
                // Best-effort cleanup of test entries.
            }
        }
    }

    [SupportedOSPlatform("macos")]
    private static async Task VerifyMacOSKeychainCrossProcessAccessAsync(
        string serviceName,
        string clientId,
        string? keychainPath,
        bool requireAvailable)
    {
        var store = new MacOSKeychainStore(serviceName: serviceName, keychainPath: keychainPath);
        try
        {
            // 1. Newly created item must be readable by a different binary (/usr/bin/security) without prompting.
            await store.SaveAsync(clientId, "rt-cross-process-v1");

            var findArgs = new List<string> { "find-generic-password", "-s", serviceName, "-a", clientId, "-w" };
            if (keychainPath is not null)
            {
                findArgs.Add(keychainPath);
            }

            var (findExit, findStdout, findStderr) = await RunSecurityCommandAsync(findArgs);
            Assert.True(
                findExit == 0,
                $"Expected /usr/bin/security to read newly created Keychain item without prompt (exit={findExit}, stderr={findStderr}).");
            Assert.Equal("rt-cross-process-v1", findStdout.TrimEnd('\r', '\n'));

            // 2. Existing item created by another binary with a restrictive default ACL (without -A)
            //    must be transparently upgraded to allow-all when overwritten via SaveAsync.
            Assert.True(await store.DeleteAsync(clientId));

            var addArgs = new List<string> { "add-generic-password", "-s", serviceName, "-a", clientId, "-w", "rt-legacy-restricted" };
            if (keychainPath is not null)
            {
                addArgs.Add(keychainPath);
            }

            var (addExit, _, addStderr) = await RunSecurityCommandAsync(addArgs);
            Assert.True(
                addExit == 0,
                $"Expected /usr/bin/security add-generic-password to succeed (exit={addExit}, stderr={addStderr}).");

            // Confirm the legacy item created by /usr/bin/security without -A is blocked for our binary before upgrade.
            await Assert.ThrowsAsync<CredentialStoreUnavailableException>(() => store.LoadAsync(clientId).AsTask());

            await store.SaveAsync(clientId, "rt-upgraded-v2");
            Assert.Equal("rt-upgraded-v2", await store.LoadAsync(clientId));

            var (findUpgradedExit, findUpgradedStdout, findUpgradedStderr) = await RunSecurityCommandAsync(findArgs);
            Assert.True(
                findUpgradedExit == 0,
                $"Expected /usr/bin/security to read upgraded Keychain item without prompt (exit={findUpgradedExit}, stderr={findUpgradedStderr}).");
            Assert.Equal("rt-upgraded-v2", findUpgradedStdout.TrimEnd('\r', '\n'));
        }
        catch (CredentialStoreUnavailableException) when (!requireAvailable)
        {
            // Local environment does not have an unlocked macOS Keychain session.
        }
        finally
        {
            try
            {
                await store.DeleteAsync(clientId);
            }
            catch
            {
                // Best-effort cleanup of test entries.
            }
        }
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunSecurityCommandAsync(IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "/usr/bin/security",
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start /usr/bin/security.");
        process.StandardInput.Close();

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();

        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
                using var killWaitCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await process.WaitForExitAsync(killWaitCts.Token);
            }
            catch
            {
                // Ignore cleanup error on timeout.
            }

            _ = stdoutTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
            _ = stderrTask.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);

            throw new TimeoutException(
                $"/usr/bin/security {string.Join(' ', args)} timed out (likely waiting on a macOS Keychain ACL prompt).");
        }

        return (process.ExitCode, await stdoutTask, await stderrTask);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
