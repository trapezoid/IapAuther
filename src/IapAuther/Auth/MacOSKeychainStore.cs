using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace IapAuther.Auth;

[SupportedOSPlatform("macos")]
internal sealed class MacOSKeychainStore : IRefreshTokenStore
{
    private const string SecurityFramework = "/System/Library/Frameworks/Security.framework/Security";
    private const string CoreFoundationFramework = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const string DefaultServiceName = "iap-auther";

    private const int ErrSecSuccess = 0;
    private const int ErrSecUserCanceled = -128;
    private const int ErrSecNotAvailable = -25291;
    private const int ErrSecAuthFailed = -25293;
    private const int ErrSecNoSuchKeychain = -25294;
    private const int ErrSecDuplicateItem = -25299;
    private const int ErrSecItemNotFound = -25300;
    private const int ErrSecNoDefaultKeychain = -25307;
    private const int ErrSecInteractionNotAllowed = -25308;
    private const int ErrSecInteractionRequired = -25315;
    private const int ErrSecDataNotAvailable = -25316;

    private const uint CfStringEncodingUtf8 = 0x08000100;

    // SecKeychainSetUserInteractionAllowed mutates process-wide state, so serialize operations.
    private static readonly Lock KeychainLock = new();

    private static readonly Lazy<nint> SecAclAuthorizationDecrypt = new(
        () => LoadSecurityConstant("kSecACLAuthorizationDecrypt"),
        LazyThreadSafetyMode.PublicationOnly);

    private readonly string _serviceName;
    private readonly string? _keychainPath;

    public MacOSKeychainStore(string? serviceName = null, string? keychainPath = null)
    {
        _serviceName = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName;
        _keychainPath = string.IsNullOrWhiteSpace(keychainPath) ? null : keychainPath;
    }

    public string BackendName => "macos-keychain";

    public ValueTask<string?> LoadAsync(string clientId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);

        var serviceBytes = Encoding.UTF8.GetBytes(_serviceName);
        var accountBytes = Encoding.UTF8.GetBytes(clientId);

        var result = ExecuteNonInteractive(keychainRef =>
        {
            var status = SecKeychainFindGenericPassword(
                keychainRef,
                (uint)serviceBytes.Length,
                serviceBytes,
                (uint)accountBytes.Length,
                accountBytes,
                out var passwordLength,
                out var passwordData,
                nint.Zero);

            if (status == ErrSecItemNotFound)
            {
                return null;
            }
            if (status != ErrSecSuccess)
            {
                throw MapSecError(status, "SecKeychainFindGenericPassword");
            }

            try
            {
                if (passwordData == nint.Zero || passwordLength == 0)
                {
                    return string.Empty;
                }

                var bytes = new byte[checked((int)passwordLength)];
                try
                {
                    Marshal.Copy(passwordData, bytes, 0, bytes.Length);
                    return Encoding.UTF8.GetString(bytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            finally
            {
                if (passwordData != nint.Zero)
                {
                    SecKeychainItemFreeContent(nint.Zero, passwordData);
                }
            }
        });

        return new ValueTask<string?>(result);
    }

    public ValueTask SaveAsync(string clientId, string refreshToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentNullException.ThrowIfNull(refreshToken);

        var serviceBytes = Encoding.UTF8.GetBytes(_serviceName);
        var accountBytes = Encoding.UTF8.GetBytes(clientId);
        var secretBytes = Encoding.UTF8.GetBytes(refreshToken);
        var secretParam = secretBytes.Length == 0 ? new byte[1] : secretBytes;

        try
        {
            ExecuteNonInteractive(keychainRef =>
            {
                var ownedDefaultKeychain = nint.Zero;
                var targetKeychain = keychainRef;
                if (targetKeychain == nint.Zero)
                {
                    var defaultStatus = SecKeychainCopyDefault(out ownedDefaultKeychain);
                    if (defaultStatus != ErrSecSuccess || ownedDefaultKeychain == nint.Zero)
                    {
                        throw MapSecError(defaultStatus, "SecKeychainCopyDefault");
                    }

                    targetKeychain = ownedDefaultKeychain;
                }

                var accessRef = nint.Zero;
                try
                {
                    accessRef = CreateAllowAllApplicationsAccess(_serviceName);
                    var status = CreateGenericPasswordItem(
                        targetKeychain,
                        accessRef,
                        serviceBytes,
                        accountBytes,
                        secretParam,
                        (uint)secretBytes.Length);

                    const int maxDuplicateRetries = 3;
                    for (var attempt = 0; status == ErrSecDuplicateItem && attempt < maxDuplicateRetries; attempt++)
                    {
                        status = ReplaceOrUpdateExistingItem(
                            targetKeychain,
                            accessRef,
                            serviceBytes,
                            accountBytes,
                            secretParam,
                            (uint)secretBytes.Length);
                    }

                    if (status != ErrSecSuccess)
                    {
                        throw MapSecError(status, "SecKeychainItemCreateFromContent");
                    }

                    return 0;
                }
                finally
                {
                    if (accessRef != nint.Zero)
                    {
                        CFRelease(accessRef);
                    }
                    if (ownedDefaultKeychain != nint.Zero)
                    {
                        CFRelease(ownedDefaultKeychain);
                    }
                }
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask<bool> DeleteAsync(string clientId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);

        var serviceBytes = Encoding.UTF8.GetBytes(_serviceName);
        var accountBytes = Encoding.UTF8.GetBytes(clientId);

        var deleted = ExecuteNonInteractive(keychainRef =>
        {
            const int maxIterations = 10_000;
            var removed = 0;

            for (var iteration = 0; iteration < maxIterations; iteration++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var status = SecKeychainFindGenericPasswordItemRef(
                    keychainRef,
                    (uint)serviceBytes.Length,
                    serviceBytes,
                    (uint)accountBytes.Length,
                    accountBytes,
                    nint.Zero,
                    nint.Zero,
                    out var itemRef);

                if (status == ErrSecItemNotFound)
                {
                    return removed > 0;
                }
                if (status != ErrSecSuccess)
                {
                    throw MapSecError(status, "SecKeychainFindGenericPassword(delete)");
                }

                try
                {
                    status = SecKeychainItemDelete(itemRef);
                    if (status == ErrSecItemNotFound)
                    {
                        continue;
                    }
                    if (status != ErrSecSuccess)
                    {
                        throw MapSecError(status, "SecKeychainItemDelete");
                    }
                    removed++;
                }
                finally
                {
                    if (itemRef != nint.Zero)
                    {
                        CFRelease(itemRef);
                    }
                }
            }

            throw new InvalidOperationException("Exceeded maximum iteration count while deleting macOS Keychain items.");
        });

        return new ValueTask<bool>(deleted);
    }

    public ValueTask<int> ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var serviceBytes = Encoding.UTF8.GetBytes(_serviceName);

        var deletedCount = ExecuteNonInteractive(keychainRef =>
        {
            const int maxIterations = 10_000;
            var removed = 0;

            for (var iteration = 0; iteration < maxIterations; iteration++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var status = SecKeychainFindGenericPasswordByServiceItemRef(
                    keychainRef,
                    (uint)serviceBytes.Length,
                    serviceBytes,
                    0,
                    nint.Zero,
                    nint.Zero,
                    nint.Zero,
                    out var itemRef);

                if (status == ErrSecItemNotFound)
                {
                    return removed;
                }
                if (status != ErrSecSuccess)
                {
                    throw MapSecError(status, "SecKeychainFindGenericPassword(clear)");
                }

                try
                {
                    status = SecKeychainItemDelete(itemRef);
                    if (status == ErrSecItemNotFound)
                    {
                        continue;
                    }
                    if (status != ErrSecSuccess)
                    {
                        throw MapSecError(status, "SecKeychainItemDelete");
                    }
                    removed++;
                }
                finally
                {
                    if (itemRef != nint.Zero)
                    {
                        CFRelease(itemRef);
                    }
                }
            }

            throw new InvalidOperationException("Exceeded maximum iteration count while clearing macOS Keychain items.");
        });

        return new ValueTask<int>(deletedCount);
    }

    private static nint CreateAllowAllApplicationsAccess(string descriptor)
    {
        var descriptorBytes = Encoding.UTF8.GetBytes(descriptor);
        var descriptorParam = descriptorBytes.Length == 0 ? new byte[1] : descriptorBytes;
        var descriptorCf = CFStringCreateWithBytes(
            nint.Zero,
            descriptorParam,
            descriptorBytes.Length,
            CfStringEncodingUtf8,
            0);
        if (descriptorCf == nint.Zero)
        {
            throw new InvalidOperationException("CFStringCreateWithBytes returned null while creating macOS Keychain access descriptor.");
        }

        var emptyTrustedApps = CFArrayCreate(nint.Zero, nint.Zero, 0, nint.Zero);
        if (emptyTrustedApps == nint.Zero)
        {
            CFRelease(descriptorCf);
            throw new InvalidOperationException("CFArrayCreate returned null while creating macOS Keychain access.");
        }

        var accessRef = nint.Zero;
        var aclList = nint.Zero;
        try
        {
            // Pass an empty trusted-application array (not NULL, which binds only to the calling
            // binary's ad-hoc code hash) and then widen the default decrypt ACL to NULL (all apps),
            // equivalent to `security add-generic-password -A`.
            var status = SecAccessCreate(descriptorCf, emptyTrustedApps, out accessRef);
            if (status != ErrSecSuccess || accessRef == nint.Zero)
            {
                throw MapSecError(status, "SecAccessCreate");
            }

            aclList = SecAccessCopyMatchingACLList(accessRef, SecAclAuthorizationDecrypt.Value);
            if (aclList == nint.Zero)
            {
                throw new InvalidOperationException("SecAccessCopyMatchingACLList returned null for kSecACLAuthorizationDecrypt.");
            }

            var aclCount = CFArrayGetCount(aclList);
            if (aclCount <= 0)
            {
                throw new InvalidOperationException("SecAccessCopyMatchingACLList returned no decrypt ACL entries.");
            }

            for (nint i = 0; i < aclCount; i++)
            {
                var aclRef = CFArrayGetValueAtIndex(aclList, i);
                if (aclRef == nint.Zero)
                {
                    continue;
                }

                // Setting applicationList to NULL grants access to all applications in the user's
                // session so ad-hoc signed `dotnet tool` binaries do not trigger repeated ACL prompts.
                status = SecACLSetContents(aclRef, nint.Zero, descriptorCf, 0);
                if (status != ErrSecSuccess)
                {
                    throw MapSecError(status, "SecACLSetContents");
                }
            }

            var result = accessRef;
            accessRef = nint.Zero;
            return result;
        }
        finally
        {
            if (aclList != nint.Zero)
            {
                CFRelease(aclList);
            }
            if (accessRef != nint.Zero)
            {
                CFRelease(accessRef);
            }
            CFRelease(emptyTrustedApps);
            CFRelease(descriptorCf);
        }
    }

    private static int CreateGenericPasswordItem(
        nint keychainRef,
        nint accessRef,
        byte[] serviceBytes,
        byte[] accountBytes,
        byte[] secretParam,
        uint secretLength)
    {
        GCHandle serviceHandle = default;
        GCHandle accountHandle = default;
        GCHandle attributesHandle = default;
        try
        {
            serviceHandle = GCHandle.Alloc(serviceBytes, GCHandleType.Pinned);
            accountHandle = GCHandle.Alloc(accountBytes, GCHandleType.Pinned);
            var servicePtr = serviceHandle.AddrOfPinnedObject();
            var accountPtr = accountHandle.AddrOfPinnedObject();
            var attributes = new[]
            {
                new SecKeychainAttribute
                {
                    Tag = MacOSKeychainNativeTypes.SecLabelItemAttr,
                    Length = (uint)serviceBytes.Length,
                    Data = servicePtr,
                },
                new SecKeychainAttribute
                {
                    Tag = MacOSKeychainNativeTypes.SecServiceItemAttr,
                    Length = (uint)serviceBytes.Length,
                    Data = servicePtr,
                },
                new SecKeychainAttribute
                {
                    Tag = MacOSKeychainNativeTypes.SecAccountItemAttr,
                    Length = (uint)accountBytes.Length,
                    Data = accountPtr,
                },
            };

            attributesHandle = GCHandle.Alloc(attributes, GCHandleType.Pinned);
            var attrList = new SecKeychainAttributeList
            {
                Count = (uint)attributes.Length,
                Attr = attributesHandle.AddrOfPinnedObject(),
            };

            return SecKeychainItemCreateFromContent(
                MacOSKeychainNativeTypes.SecGenericPasswordItemClass,
                ref attrList,
                secretLength,
                secretParam,
                keychainRef,
                accessRef,
                nint.Zero);
        }
        finally
        {
            if (attributesHandle.IsAllocated)
            {
                attributesHandle.Free();
            }
            if (accountHandle.IsAllocated)
            {
                accountHandle.Free();
            }
            if (serviceHandle.IsAllocated)
            {
                serviceHandle.Free();
            }
        }
    }

    private static int ReplaceOrUpdateExistingItem(
        nint keychainRef,
        nint accessRef,
        byte[] serviceBytes,
        byte[] accountBytes,
        byte[] secretParam,
        uint secretLength)
    {
        var status = SecKeychainFindGenericPasswordItemRef(
            keychainRef,
            (uint)serviceBytes.Length,
            serviceBytes,
            (uint)accountBytes.Length,
            accountBytes,
            nint.Zero,
            nint.Zero,
            out var itemRef);

        if (status == ErrSecItemNotFound)
        {
            return CreateGenericPasswordItem(
                keychainRef,
                accessRef,
                serviceBytes,
                accountBytes,
                secretParam,
                secretLength);
        }

        if (status != ErrSecSuccess)
        {
            throw MapSecError(status, "SecKeychainFindGenericPassword(update)");
        }

        try
        {
            // Delete and recreate with the allow-all SecAccessRef so items created by older versions
            // (with restrictive per-binary ACLs) are transparently upgraded on re-login or rotation.
            var deleteStatus = SecKeychainItemDelete(itemRef);
            if (deleteStatus == ErrSecSuccess || deleteStatus == ErrSecItemNotFound)
            {
                return CreateGenericPasswordItem(
                    keychainRef,
                    accessRef,
                    serviceBytes,
                    accountBytes,
                    secretParam,
                    secretLength);
            }

            var modifyStatus = SecKeychainItemModifyAttributesAndData(
                itemRef,
                nint.Zero,
                secretLength,
                secretParam);
            if (modifyStatus != ErrSecSuccess)
            {
                throw MapSecError(modifyStatus, "SecKeychainItemModifyAttributesAndData");
            }

            return ErrSecSuccess;
        }
        finally
        {
            if (itemRef != nint.Zero)
            {
                CFRelease(itemRef);
            }
        }
    }

    private static nint LoadSecurityConstant(string symbolName)
    {
        var library = NativeLibrary.Load(SecurityFramework);
        var symbolAddress = NativeLibrary.GetExport(library, symbolName);
        var value = Marshal.ReadIntPtr(symbolAddress);
        if (value == nint.Zero)
        {
            throw new InvalidOperationException($"Security.framework symbol '{symbolName}' resolved to null.");
        }
        return value;
    }

    private T ExecuteNonInteractive<T>(Func<nint, T> action)
    {
        lock (KeychainLock)
        {
            var interactionModified = false;
            byte previousAllowed = 1;
            if (SecKeychainGetUserInteractionAllowed(out previousAllowed) == ErrSecSuccess && previousAllowed != 0)
            {
                if (SecKeychainSetUserInteractionAllowed(0) == ErrSecSuccess)
                {
                    interactionModified = true;
                }
            }

            var keychainRef = nint.Zero;
            try
            {
                if (_keychainPath is not null)
                {
                    var openStatus = SecKeychainOpen(_keychainPath, out keychainRef);
                    if (openStatus != ErrSecSuccess)
                    {
                        throw MapSecError(openStatus, "SecKeychainOpen");
                    }

                    // Validate the target keychain exists cleanly rather than waiting for an opaque error.
                    var statusCheck = SecKeychainGetStatus(keychainRef, out _);
                    if (statusCheck != ErrSecSuccess)
                    {
                        throw MapSecError(statusCheck, "SecKeychainGetStatus");
                    }
                }

                return action(keychainRef);
            }
            finally
            {
                if (keychainRef != nint.Zero)
                {
                    CFRelease(keychainRef);
                }
                if (interactionModified)
                {
                    _ = SecKeychainSetUserInteractionAllowed(previousAllowed);
                }
            }
        }
    }

    private static Exception MapSecError(int status, string operation)
    {
        var description = CopyErrorDescription(status);
        var detail = string.IsNullOrWhiteSpace(description)
            ? $"{operation} failed with OSStatus {status}"
            : $"{operation} failed with OSStatus {status}: {description}";

        return status switch
        {
            ErrSecNotAvailable
                or ErrSecAuthFailed
                or ErrSecNoSuchKeychain
                or ErrSecNoDefaultKeychain
                or ErrSecInteractionNotAllowed
                or ErrSecInteractionRequired
                or ErrSecDataNotAvailable
                or ErrSecUserCanceled
                => new CredentialStoreUnavailableException(detail),
            _ => new InvalidOperationException(detail),
        };
    }

    private static string? CopyErrorDescription(int status)
    {
        var cfStr = SecCopyErrorMessageString(status, nint.Zero);
        if (cfStr == nint.Zero)
        {
            return null;
        }

        try
        {
            var length = CFStringGetLength(cfStr);
            if (length <= 0)
            {
                return null;
            }

            var maxBytes = CFStringGetMaximumSizeForEncoding(length, CfStringEncodingUtf8);
            if (maxBytes <= 0)
            {
                return null;
            }

            var buffer = new byte[checked((int)maxBytes + 1)];
            if (CFStringGetCString(cfStr, buffer, buffer.Length, CfStringEncodingUtf8) == 0)
            {
                return null;
            }

            var nulIndex = Array.IndexOf(buffer, (byte)0);
            var count = nulIndex >= 0 ? nulIndex : buffer.Length;
            return Encoding.UTF8.GetString(buffer, 0, count);
        }
        finally
        {
            CFRelease(cfStr);
        }
    }

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainOpen(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string pathName,
        out nint keychain);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainCopyDefault(out nint keychain);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainGetStatus(nint keychain, out uint keychainStatus);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainGetUserInteractionAllowed(out byte state);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainSetUserInteractionAllowed(byte state);

    [DllImport(SecurityFramework)]
    private static extern int SecAccessCreate(
        nint descriptor,
        nint trustedlist,
        out nint accessRef);

    [DllImport(SecurityFramework)]
    private static extern nint SecAccessCopyMatchingACLList(
        nint accessRef,
        nint authorizationTag);

    [DllImport(SecurityFramework)]
    private static extern int SecACLSetContents(
        nint acl,
        nint applicationList,
        nint description,
        ushort promptSelector);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainItemCreateFromContent(
        uint itemClass,
        ref SecKeychainAttributeList attrList,
        uint length,
        byte[] data,
        nint keychainRef,
        nint initialAccess,
        nint itemRef);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainFindGenericPassword(
        nint keychainOrArray,
        uint serviceNameLength,
        byte[] serviceName,
        uint accountNameLength,
        byte[] accountName,
        out uint passwordLength,
        out nint passwordData,
        nint itemRef);

    [DllImport(SecurityFramework, EntryPoint = "SecKeychainFindGenericPassword")]
    private static extern int SecKeychainFindGenericPasswordItemRef(
        nint keychainOrArray,
        uint serviceNameLength,
        byte[] serviceName,
        uint accountNameLength,
        byte[] accountName,
        nint passwordLengthMustBeZero,
        nint passwordDataMustBeZero,
        out nint itemRef);

    [DllImport(SecurityFramework, EntryPoint = "SecKeychainFindGenericPassword")]
    private static extern int SecKeychainFindGenericPasswordByServiceItemRef(
        nint keychainOrArray,
        uint serviceNameLength,
        byte[] serviceName,
        uint accountNameLengthMustBeZero,
        nint accountNameMustBeZero,
        nint passwordLengthMustBeZero,
        nint passwordDataMustBeZero,
        out nint itemRef);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainItemModifyAttributesAndData(
        nint itemRef,
        nint attrList,
        uint length,
        byte[] data);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainItemDelete(nint itemRef);

    [DllImport(SecurityFramework)]
    private static extern int SecKeychainItemFreeContent(nint attrList, nint data);

    [DllImport(SecurityFramework)]
    private static extern nint SecCopyErrorMessageString(int status, nint reserved);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFStringCreateWithBytes(
        nint alloc,
        byte[] bytes,
        nint numBytes,
        uint encoding,
        byte isExternalRepresentation);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFArrayCreate(
        nint allocator,
        nint values,
        nint numValues,
        nint callBacks);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFArrayGetCount(nint theArray);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFArrayGetValueAtIndex(nint theArray, nint idx);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFStringGetLength(nint theString);

    [DllImport(CoreFoundationFramework)]
    private static extern nint CFStringGetMaximumSizeForEncoding(nint length, uint encoding);

    [DllImport(CoreFoundationFramework)]
    private static extern byte CFStringGetCString(nint theString, byte[] buffer, nint bufferSize, uint encoding);

    [DllImport(CoreFoundationFramework)]
    private static extern void CFRelease(nint cf);
}

internal static class MacOSKeychainNativeTypes
{
    public const uint SecGenericPasswordItemClass = 0x67656E70u; // 'genp'
    public const uint SecLabelItemAttr = 0x6C61626Cu;            // 'labl'
    public const uint SecAccountItemAttr = 0x61636374u;          // 'acct'
    public const uint SecServiceItemAttr = 0x73766365u;          // 'svce'
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecKeychainAttribute
{
    public uint Tag;
    public uint Length;
    public nint Data;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecKeychainAttributeList
{
    public uint Count;
    public nint Attr;
}
