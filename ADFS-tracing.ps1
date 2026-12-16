############################################################################################################
# ADFS troubleshooting - Data Collection
# Supported OS versions: Windows Server 2012 R2 to Server 2025
# Supported role: ADFS and Web Application Proxy on 2012 R2 to 2025
#
# ENCODING: save this file as UTF-8 WITH BOM. Windows PowerShell 5.1 reads files without a BOM as ANSI,
#           which corrupts the Japanese, Chinese and Arabic UI texts (and can break parsing).
############################################################################################################

<#
.SYNOPSIS
    Collects diagnostic data from AD FS and Web Application Proxy (WAP) servers for Microsoft Support.

.DESCRIPTION
    Collects AD FS / WAP configuration, related Windows settings, event logs and, optionally,
    runtime traces (http.sys, schannel, Kerberos/NTLM, AD FS and DRS debug logs, network,
    performance counters, LDAP or WAP traces).

    Without -Path the script opens an interactive dialog and ignores the other switches.
    With -Path it runs from the console:
      - without -Tracing it collects configuration only;
      - with -Tracing it pauses after preparation, starts tracing on CTRL+Y,
        and stops tracing on the second CTRL+Y. PowerShell ISE is not supported.

    At the end the data is compressed into a single .zip file in the destination folder.
    The collected data may contain personally identifiable information (PII), such as
    IP addresses, computer names and user names. Use a secure file transfer when sharing it.

    Requires administrative rights and a Windows Server OS.

.PARAMETER Path
    Destination folder for the collected data: local (C:\folder), UNC (\\server\share)
    or relative (.\folder). Created if it does not exist. Expect 4-10 GB of free space
    when tracing. If omitted, the interactive dialog is shown.

.PARAMETER Tracing
    Runtime tracing scenario. If omitted, only configuration data is collected and the
    other trace switches are ignored.

.PARAMETER NetworkTracing
    Adds a network trace (netsh). Requires -Tracing.

.PARAMETER LDAPTracing
    Adds LDAP client debug tracing. Requires -Tracing. AD FS servers only.
    May cause a service restart.

.PARAMETER WAPTracing
    Adds Web Application Proxy debug tracing. Requires -Tracing. WAP servers only.

.PARAMETER PerfTracing
    Adds performance counter collection for the duration of the trace. Requires -Tracing.

.PARAMETER AcceptEula
    Accepts the EULA without showing the license dialog (for automation/runbooks).
    The acceptance is stored in HKCU:\Software\Microsoft\CESDiagnosticTools.

.EXAMPLE
    .\ADFS-tracing.ps1

    Opens the interactive dialog.

.EXAMPLE
    .\ADFS-tracing.ps1 -Path C:\tracing

    Collects configuration data only (no runtime traces) to C:\tracing.

.EXAMPLE
    .\ADFS-tracing.ps1 -Path C:\tracing -Tracing -NetworkTracing

    Runtime tracing including a network trace. Press CTRL+Y to start and again to stop.

.EXAMPLE
    .\ADFS-tracing.ps1 -Path \\fileserver\traces -Tracing -NetworkTracing -PerfTracing -AcceptEula

    Runtime tracing with network trace and performance counters to a UNC path,
    skipping the EULA dialog.

.NOTES
    Output: <COMPUTERNAME>_ADFS_traces_<yyyy-MM-dd_HH-mm>.zip in the destination folder.

.LINK
    https://github.com/CSS-Identity/ADFS-Diag
#>
[CmdletBinding()]
param (
    [Parameter(Mandatory=$false)]
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        # keep in sync with Test-PathFormat (script functions are not available during parameter binding)
        $pattern = '^(?:[a-zA-Z]:\\|\\\\[^<>:"/\\|?*]+\\[^<>:"/\\|?*]+(?:\\|$)|\.{1,2}\\)([^<>:"\\|?*]+\\)*[^<>:"\\|?*]*$'
        if ($_ -notmatch $pattern) {
            throw "The path '$_' is not a valid filesystem path. Use a local (C:\folder), UNC (\\server\share), or relative (.\folder) path."
        }
        return $true
    })]
    [string] $Path,

    [Parameter(Mandatory=$false)]
    [switch]$Tracing,

    [Parameter(Mandatory=$false)]
    [switch]$NetworkTracing,

    [Parameter(Mandatory=$false)]
    [switch]$LDAPTracing,

    [Parameter(Mandatory=$false)]
    [switch]$WAPTracing,

    [Parameter(Mandatory=$false)]
    [switch]$PerfTracing,

    [Parameter(Mandatory=$false)]
    [switch]$AcceptEula
)


##########################################################################
#region Assembly Dependencies
Add-Type -AssemblyName System.ServiceProcess
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.DirectoryServices.Protocols
Add-Type -AssemblyName System.Net.Http

#TypeDefinition for interop with native APIs
Add-Type -TypeDefinition @"
    using System;
    using System.Text.RegularExpressions;
    using System.Runtime.InteropServices;

    public enum AccessType
    {
        DefaultProxy = 0,
        NoProxy = 1,
        NamedProxy = 3,
        AutomaticProxy = 4
    }

    // Managed result types (plain data, not marshalled)
    public struct WINHTTP_PROXY_INFO
    {
        public AccessType AccessType;
        public string Proxy;
        public string Bypass;
    }

    public struct WinhttpCurrentUserIeProxyConfig
    {
        public bool AutoDetect;
        public string AutoConfigUrl;
        public string Proxy;
        public string ProxyBypass;
    }

    public class WinHttp
    {
        // WinHTTP allocates the returned strings and documents that the caller must release them with GlobalFree.
        // Marshalling them as string would let .NET release them with CoTaskMemFree (wrong allocator), so the
        // native structs use IntPtr: the text is copied with PtrToStringUni and the memory released with GlobalFree.
        [StructLayout(LayoutKind.Sequential)]
        private struct NATIVE_PROXY_INFO
        {
            public AccessType AccessType;
            public IntPtr Proxy;
            public IntPtr Bypass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NATIVE_IE_PROXY_CONFIG
        {
            [MarshalAs(UnmanagedType.Bool)]
            public bool AutoDetect;
            public IntPtr AutoConfigUrl;
            public IntPtr Proxy;
            public IntPtr ProxyBypass;
        }

        [DllImport("winhttp.dll", SetLastError = true)]
        private static extern bool WinHttpGetDefaultProxyConfiguration(ref NATIVE_PROXY_INFO config);
        [DllImport("winhttp.dll", SetLastError = true)]
        private static extern bool WinHttpGetIEProxyConfigForCurrentUser(ref NATIVE_IE_PROXY_CONFIG config);
        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalFree(IntPtr hMem);

        private static string ReadString(IntPtr p) { return p == IntPtr.Zero ? null : Marshal.PtrToStringUni(p); }
        private static void FreeString(IntPtr p)   { if (p != IntPtr.Zero) { GlobalFree(p); } }

        // System (WinHTTP) proxy, as configured with 'netsh winhttp set proxy'
        public static WINHTTP_PROXY_INFO GetDefaultProxyConfiguration()
        {
            NATIVE_PROXY_INFO native = new NATIVE_PROXY_INFO();
            WINHTTP_PROXY_INFO result = new WINHTTP_PROXY_INFO();
            try
            {
                if (WinHttpGetDefaultProxyConfiguration(ref native))
                {
                    result.AccessType = native.AccessType;
                    result.Proxy      = ReadString(native.Proxy);
                    result.Bypass     = ReadString(native.Bypass);
                }
            }
            finally
            {
                FreeString(native.Proxy);
                FreeString(native.Bypass);
            }
            return result;
        }

        // User proxy (Internet Options / Settings > Proxy) of the account running the script
        public static WinhttpCurrentUserIeProxyConfig GetIEProxyConfigForCurrentUser()
        {
            NATIVE_IE_PROXY_CONFIG native = new NATIVE_IE_PROXY_CONFIG();
            WinhttpCurrentUserIeProxyConfig result = new WinhttpCurrentUserIeProxyConfig();
            try
            {
                if (WinHttpGetIEProxyConfigForCurrentUser(ref native))
                {
                    result.AutoDetect    = native.AutoDetect;
                    result.AutoConfigUrl = ReadString(native.AutoConfigUrl);
                    result.Proxy         = ReadString(native.Proxy);
                    result.ProxyBypass   = ReadString(native.ProxyBypass);
                }
            }
            finally
            {
                FreeString(native.AutoConfigUrl);
                FreeString(native.Proxy);
                FreeString(native.ProxyBypass);
            }
            return result;
        }
    }
    [Flags]
    public enum EncTypes
    {
        NULL_DEFAULTS_TO_RC4_HMAC = 0x0,
        DES_CBC_CRC = 0x01,
        DES_CBC_MD5 = 0x02,
        RC4_HMAC = 0x04,
        AES128_CTS_HMAC_SHA1_96 = 0x08,
        AES256_CTS_HMAC_SHA1_96 = 0x10,
        AES256_CTS_HMAC_SHA1_96_SK = 0x20,  // AES session key (e.g. 0x38 = AES + AES-SK, 0x24 = RC4 + AES-SK)
        FAST_Supported = 0x10000,
        CompoundIdentity = 0x20000,
        Claims_Supported = 0x40000,
        Sid_Compression_Disabled = 0x80000
    }

    public class KrbEnum
    {
        public static string[] EnumerateKrb(int encType)
        {
        EncTypes  type = (EncTypes)encType;
        string[] result = type.ToString().Split(new[] { ", " }, StringSplitOptions.RemoveEmptyEntries);
        return result;
        }
    }

    public class ServiceConfigHelper
    {
  
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    public struct QUERY_SERVICE_CONFIG
    {
        public int dwServiceType;
        public int dwStartType;
        public int dwErrorControl;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpBinaryPathName;
        public int dwTagId;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpLoadOrderGroup;
        public int dwDependencies;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string lpServiceStartName; // This is the service account name
        public IntPtr lpDisplayName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenSCManager(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool QueryServiceConfig(IntPtr hService, IntPtr lpServiceConfig, int cbBufSize, out int pcbBytesNeeded);

    // Least privilege: CONNECT is enough to open a service; the account is read via the service handle (SERVICE_QUERY_CONFIG)
    const uint SC_MANAGER_CONNECT = 0x0001;
    const uint SERVICE_QUERY_CONFIG = 0x0001;

    // Method to get the service account name
    public static string GetServiceAccount(string serviceName)
    {
        IntPtr scmHandle = IntPtr.Zero;
        IntPtr serviceHandle = IntPtr.Zero;
        IntPtr queryConfigBuffer = IntPtr.Zero;
        try
        {
            scmHandle = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scmHandle == IntPtr.Zero)
            {
                return "OpenSCManager_failed";
            }

            serviceHandle = OpenService(scmHandle, serviceName, SERVICE_QUERY_CONFIG);
            if (serviceHandle == IntPtr.Zero)
            {
                return "OpenService_failed";
            }

            int bytesNeeded = 0;
            QueryServiceConfig(serviceHandle, IntPtr.Zero, 0, out bytesNeeded); // Find out how much memory is needed

            queryConfigBuffer = Marshal.AllocHGlobal(bytesNeeded);
            if (!QueryServiceConfig(serviceHandle, queryConfigBuffer, bytesNeeded, out bytesNeeded))
            {
                return "QueryServiceConfig_failed";
            }

            QUERY_SERVICE_CONFIG qsc = (QUERY_SERVICE_CONFIG)Marshal.PtrToStructure(queryConfigBuffer, typeof(QUERY_SERVICE_CONFIG));
            return qsc.lpServiceStartName;
        }
        finally
        {
            // always release buffer and handles, also when an exception occurs
            if (queryConfigBuffer != IntPtr.Zero) { Marshal.FreeHGlobal(queryConfigBuffer); }
            if (serviceHandle != IntPtr.Zero)     { CloseServiceHandle(serviceHandle); }
            if (scmHandle != IntPtr.Zero)         { CloseServiceHandle(scmHandle); }
        }
    }
    }
"@
#endregion Assembly Dependencies
##########################################################################

#region Parameters
[Version]$WinVer = [System.Environment]::OSVersion.Version
$scriptversion = "v26.12"

#Event logs
$ADFSDebugEvents = "Microsoft-Windows-CAPI2/Operational","AD FS Tracing/Debug","Device Registration Service Tracing/Debug"
$WAPDebugEvents  = "Microsoft-Windows-CAPI2/Operational","AD FS Tracing/Debug","Microsoft-Windows-WebApplicationProxy/Session"

$ADFSExportEvents = 'System','Application','Security','AD FS Tracing/Debug','AD FS/Admin','Microsoft-Windows-CAPI2/Operational','Device Registration Service Tracing/Debug','DRS/Admin'
$WAPExportEvents  = 'System','Application','Security','AD FS Tracing/Debug','AD FS/Admin','Microsoft-Windows-CAPI2/Operational','Microsoft-Windows-WebApplicationProxy/Admin','Microsoft-Windows-WebApplicationProxy/Session'

#Definition Netlogon Debug Logging
$setDBFlag = 'DBFlag'
$setvaltype = [Microsoft.Win32.RegistryValueKind]::String
$setvalue = "0x2fffffff"

# Netlogon increase size to 100MB = 102400000Bytes = 0x61A8000)
$setNLMaxLogSize = 'MaximumLogFileSize'
$setvaltype2 = [Microsoft.Win32.RegistryValueKind]::DWord
$setvalue2 = 0x061A8000

# Store the original values to revert the config after collection
# Netlogon Parameters key (relative to HKLM). The original values (existence, data and type)
# are captured in Enable-NetlogonDebug right before they are changed, and restored in Disable-NetlogonDebug.
$NetlogonParamsKey = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
$NetlogonOriginal  = @{}

# Event log configuration (IsEnabled, MaximumSizeInBytes, ProviderLevel) before the run, per log name.
# Captured by Enable-DebugEventLog right before a log is changed, restored by Disable-DebugEventLog.
$EventLogOriginal  = @{}

# LDAP client tracing: per-process subkeys (relative to HKLM), created by Start-LdapTrace and always removed by Stop-LdapTrace.
# These keys do not exist by default and are only set for troubleshooting, so keys left over from earlier work are removed as well.
$LdapTraceKey       = 'SYSTEM\CurrentControlSet\Services\ldap\Tracing'
$LdapTraceProcesses = @('powershell_ise.exe', 'powershell.exe', 'pwsh.exe', 'Microsoft.IdentityServer.ServiceHost.exe', 'wsmprovhost.exe')

#ETW Trace providers for SSL,kerberos,ntlm,http.sys
$LogmanOn = 'logman.exe create trace "schannel" -ow -o .\schannel.etl -p {37D2C3CD-C5D4-4587-8531-4696C44244C8} 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 1024 -ets',`
'logman create trace "dcloc" -ow -o .\dcloc_krb_ntlmauth.etl -p "Microsoft-Windows-DCLocator" 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 1024 -ets',`
'logman update trace "dcloc" -p {6B510852-3583-4E2D-AFFE-A67F9F223438} 0xffffffffffffffff 0xff -ets',`
'logman update trace "dcloc" -p {5BBB6C18-AA45-49B1-A15F-085F7ED0AA90} 0xffffffffffffffff 0xff -ets',`
'logman create trace "minio_http" -ow -o .\http_trace.etl -p "Microsoft-Windows-HttpService" 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 2048 -ets',`
'logman update trace "minio_http" -p "Microsoft-Windows-HttpEvent" 0xffffffffffffffff 0xff -ets',`
'logman update trace "minio_http" -p "Microsoft-Windows-Http-SQM-Provider" 0xffffffffffffffff 0xff -ets',`
'logman update trace "minio_http" -p {B3A7698A-0C45-44DA-B73D-E181C9B5C8E6} 0xffffffffffffffff 0xff -ets'

$LogmanOff = 'logman stop "schannel" -ets',`
'logman stop "minio_http" -ets',`
'logman stop "dcloc" -ets'

#ldap debug traces; process filters are set in the function to enable ldap tracing
$ldapetlOn='logman create trace "adfs_ldap" -ow -o .\ldap.etl -p "Microsoft-Windows-ADSI" 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 4096 -ets',`
'logman update trace "adfs_ldap" -p "Microsoft-Windows-LDAP-Client" 0xffffffffffffffff 0xff -ets'

$ldapetlOff= 'logman stop "adfs_ldap" -ets'

#Web Application Proxy Traces
$WAPTraceOn = 'logman create trace "WebAppProxy" -ow -o .\wap_trace.etl -p {66C13383-C691-4CF7-B404-7E172E2DC0C2} 0xffffffffffffffff 0xff -nb 16 16 -bs 1024 -mode Circular -f bincirc -max 4096 -ets ',`
'logman update trace "WebAppProxy" -p {7B879E0C-83A7-4DCA-8492-063A257D4288} 0xffffffffffffffff 0xff -ets',`
'logman update trace "WebAppProxy" -p {DBD9121B-9FC9-4725-B35D-EC411FC28196} 0xffffffffffffffff 0xff -ets',`
'logman update trace "WebAppProxy" -p {2C7484EA-F1AC-4A4F-8FF0-39222A187F0D} 0xffffffffffffffff 0xff -ets',`
'logman update trace "WebAppProxy" -p {6519B1CA-2DD1-45D8-A53A-34D03B24EF58} 0xffffffffffffffff 0xff -ets'
$WapTraceOff = "logman -stop WebAppProxy -ets" 

#NetworkCapture+genericInternetTraffic
$EnableNetworkTracer = 'netsh trace start scenario=internetServer capture=yes report=disabled overwrite=yes maxsize=500 tracefile=.\%COMPUTERNAME%-network.etl'
$DisableNetworkTracer = 'netsh trace stop'

#Performance Counters
$perfcnt = @{
    ADFSMain        = @{ CounterName = "\AD FS\*";  Type = "ADFSBackend" }
    ADFSCrypto      = @{ CounterName = "\AD FS Cryptographic Counters(*)\*";  Type = "ADFSBackend"  }
    ADFSAttStore    = @{ CounterName = "\AD FS Attribute Store Counters(*)\*"; Type = "ADFSBackend" }
    ADFSDomCount    = @{ CounterName = "\AD FS Domain Connection Counters\*"; Type = "ADFSBackend" }
    ADFSExtAuth     = @{ CounterName = "\AD FS External Authentication Provider Counters\*"; Type = "ADFSBackend" }
    ADFSNode2Node   = @{ CounterName = "\AD FS Inter-node Communication Counters(*)\*"; Type = "ADFSBackend" }
    ADFSLocalClaims = @{ CounterName = "\AD FS Local Claims Provider Connections(*)\*"; Type = "ADFSBackend" }
    WIDDBCounter    = @{ CounterName = '\MSSQL$MICROSOFT##WID:Databases(*)\*'; Type = "WID" }
    ADFSProxy       = @{ CounterName = "\AD FS Proxy\*"; Type="ADFSProxy"}
    WAPPerf         = @{ CounterName = "\Web Application Proxy\*"; Type="ADFSProxy"}
    TCPCounter      = @{ CounterName = "\TCPv4\*"; Type="General"}
    Memory          = @{ CounterName = "\Memory\*"; Type="General"}
    Processor       = @{ CounterName = "\Processor(*)\*"; Type="General"}
    Process         = @{ CounterName = "\Process(*)\*"; Type="General"}
}

#Collection for Additional Files
$Filescollector = 'copy /y %windir%\debug\netlogon.*  ',`
'ipconfig /all > %COMPUTERNAME%-ipconfig-all.txt',`
'nltest /trusted_domains > %COMPUTERNAME%-nltest-trusted_domains.txt',`
'netsh dnsclient show state > %COMPUTERNAME%-netsh-dnsclient-show-state.txt',`
'route print > %COMPUTERNAME%-route-print.txt',`
'netsh advfirewall show global > %COMPUTERNAME%-netsh-int-advf-show-global.txt',`
'netsh int ipv4 show dynamicport tcp > %COMPUTERNAME%-netsh-int-ipv4-show-dynamicport-tcp.txt',`
'netsh int ipv4 show dynamicport udp > %COMPUTERNAME%-netsh-int-ipv4-show-dynamicport-udp.txt',`
'netsh int ipv6 show dynamicport tcp > %COMPUTERNAME%-netsh-int-ipv6-show-dynamicport-tcp.txt',`
'netsh int ipv6 show dynamicport udp > %COMPUTERNAME%-netsh-int-ipv6-show-dynamicport-udp.txt',`
'netsh http show cacheparam > %COMPUTERNAME%-netsh-http-show-cacheparam.txt',`
'netsh http show cachestate > %COMPUTERNAME%-netsh-http-show-cachestate.txt',`
'netsh http show sslcert > %COMPUTERNAME%-netsh-http-show-sslcert.txt',`
'netsh http show iplisten > %COMPUTERNAME%-netsh-http-show-iplisten.txt',`
'netsh http show servicestate > %COMPUTERNAME%-netsh-http-show-servicestate.txt',`
'netsh http show timeout > %COMPUTERNAME%-netsh-http-show-timeout.txt',`
'netsh http show urlacl > %COMPUTERNAME%-netsh-http-show-urlacl.txt',`
'GPResult /f /h %COMPUTERNAME%-GPReport.html',`
'systeminfo > %COMPUTERNAME%-sysinfo.txt',`
'regedit /e %COMPUTERNAME%-reg-NTDS-port-and-other-params.txt HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\parameters',`
'regedit /e %COMPUTERNAME%-reg-NETLOGON-port-and-other-params.txt HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\parameters'

#Enum forDotNetReleases
#https://learn.microsoft.com/en-us/dotnet/framework/migration-guide/how-to-determine-which-versions-are-installed#version_table
#https://learn.microsoft.com/de-de/lifecycle/products/microsoft-net-framework
$fxversions = @{
        ".NET Framework 4.5 (all OS)"           = 378389
        ".NET Framework 4.5.1 (2012R2)"         = 378675
        ".NET Framework 4.5.1 (Windows other)"  = 378758
        ".NET Framework 4.5.2 (all OS)"         = 379893
        ".NET Framework 4.6 (Win 10)"           = 393295
        ".NET Framework 4.6 (other OS)"         = 393297
        ".NET Framework 4.6.1 (Win 10 1511)"    = 394254
        ".NET Framework 4.6.1 (all OS)"         = 394271
        ".NET Framework 4.6.2 (RS1/2016)"       = 394802
        ".NET Framework 4.6.2 (all OS)"         = 394806
        ".NET Framework 4.7 (Win 10 1703/RS2)"  = 460798
        ".NET Framework 4.7 (all OS)"           = 460805
        ".NET Framework 4.7.1 (Win 10 1709/RS3)"= 461308
        ".NET Framework 4.7.1 (all Other)"      = 461310
        ".NET Framework 4.7.2 (Win10 1803)"     = 461808
        ".NET Framework 4.7.2 (all OS)"         = 461814
        ".NET Framework 4.8 (Win 10 19H1/19H2)" = 528040
        ".NET Framework 4.8 (Win 10 20H1-22H2)" = 528372
        ".NET Framework 4.8 (Win 11/Server22)"  = 528449
        ".NET Framework 4.8 (other OS)"         = 528049
        ".NET Framework 4.8.1 (Win11 2022)"     = 533320
        ".NET Framework 4.8.1 (other OS)"       = 533325
        ".NET Framework 4.8.1 (Win11 2025)"     = 533509
        ".NET Framework 4.8.1 (Win11 26300)"    = 534296
}
#endregion
##########################################################################
#region Localization
function Get-UILocalizedStrings {
    param([bool]$isproxy)
    return @{
    EN = @{
        WindowTitle      = "ADFS Trace Collector"
        ScenarioHeader   = "Scenario"
        ConfigOnly       = "Configuration only"
        RuntimeTracing   = "Runtime Tracing"
        OptionsHeader    = "Options"
        NetTraceLabel    = "Include Network Traces"
        PerfLabel        = "Include Performance Counter"
        AdvancedHeader   = "Advanced Options"
        AdvancedWarning  = if (!$isproxy) { "May cause service restarts" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "LDAP Traces" } else { "WAP Traces" }
        DestFolder       = "Destination Folder"
        BrowseBtn        = "Browse..."
        OkBtn            = "OK"
        CancelBtn        = "Cancel"
        FBTitle          = "Select Folder"
        FBPrompt         = "Select a destination folder:"
        FBOk             = "OK"
        FBCancel         = "Cancel"
        FBNewFolder      = "New Folder"
        DescriptionParts = @(
            @{ Text = "This script collects diagnostic data from your ADFS environment, including configuration details and related Windows settings."; Bold = $false; Indent = $false }
            @{ Text = "The collected data may contain Personally Identifiable Information (PII) and/or sensitive data, such as (but not limited to) IP addresses; PC names; and user names."; Bold = $false; Indent = $false }
            @{ Text = "When sharing data with Microsoft Support a **Secure File Transfer** tool must be used - Discuss this with your support professional and also any concerns you may have."; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "The script supports two scenarios:  **Configuration only** and **Runtime tracing**."; Bold = $false; Indent = $false }
            @{ Text = "**Configuration only** collects static configuration information and relevant event logs and is primarily used for post-mortem scenarios and when validating existing configurations."; Bold = $false; Indent = $true }
            @{ Text = "**Runtime tracing** allows for troubleshooting problems that can be actively reproduced. The data collection in Runtime tracing is furthermore extensible through the following options:
`t-***Network Traces*** : *enabled by default* 
`t-***Performance Counters*** : *disabled by default; only needed for performance related issues*
`t-***LDAP traces*** : *ADFS servers only; disabled by default - should only be enabled if required by Microsoft Support*
`t-***WAP Traces*** : *WAP servers only; disabled by default - use when troubleshooting app publishing*"; Bold = $false; Indent = $true }
            @{ Text = "*unless otherwise instructed we recommend to keep the default options"; Bold = $false; Indent = $true }
            @{ Text = "Type a file path or click Browse to select a destination folder for the collected data. Ensure that the selected location has sufficient free space (expect between **4 GB** and **10 GB**) and that you have write permissions to it."; Bold = $false; Indent = $true }
            @{ Text = "Once you click **OK**, the script collects the configuration information and prepares the trace logs. It will pause when preparations are completed awaiting further input. This pause lets you set up tracing on additional farm nodes."; Bold = $false; Indent = $true }
            @{ Text = "When all systems are setup for tracing press '**CTRL + Y**' to start capturing data. Repeat this step on each node you want to run the traces on."; Bold = $false; Indent = $true }
            @{ Text = "The script will confirm when tracing is active and you can then reproduce the problem.
Press '**CTRL + Y**' again to stop the tracing."; Bold = $false; Indent = $true }
            @{ Text = "At completion, the temporary folder will be compressed into a single **.zip** file at the specified destination folder."; Bold = $false; Indent = $true }
            @{ Text = "**Important:**
`t- try to run the capture during periods of low authentication activity.
`t- the script is intended for short diagnostic sessions - do not leave it running for extended periods.
`t- Security Events: limited to the duration of the runtime trace; last 60 minutes when using configuration only
`t- traces are written to circular buffers inside a temporary folder at the selected path (e.g. C:\tracing\temporary)."; Bold = $false; Indent = $true }
        )
    }
    JP = @{
        WindowTitle      = "ADFS トレース コレクター"
        ScenarioHeader   = "情報採取シナリオ"
        ConfigOnly       = "ADFS 構成のみ"
        RuntimeTracing   = "ランタイム トレース"
        OptionsHeader    = "採取オプション"
        NetTraceLabel    = "ネットワーク トレースを含める"
        PerfLabel        = "パフォーマンス カウンターを含める"
        AdvancedHeader   = "詳細オプション"
        AdvancedWarning  = if (!$isproxy) { "サービスの再起動が発生する場合があります" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "LDAP トレース" } else { "WAP トレース" }
        DestFolder       = "保存先フォルダー"
        BrowseBtn        = "参照..."
        OkBtn            = "OK"
        CancelBtn        = "キャンセル"
        FBTitle          = "フォルダーの選択"
        FBPrompt         = "保存先フォルダーを選択してください:"
        FBOk             = "OK"
        FBCancel         = "キャンセル"
        FBNewFolder      = "新しいフォルダー"
        DescriptionParts = @(
            @{ Text = "このスクリプトは、ADFS 構成の詳細や関連する Windows 設定を含む、ADFS 環境の診断データを収集します。"; Bold = $false; Indent = $false }
            @{ Text = "収集されたデータには、IP アドレス、PC 名、ユーザー名などの個人を特定できる情報 (PII) や機密データが含まれる場合があります。"; Bold = $false; Indent = $false }
            @{ Text = "Microsoft Support とデータを共有する場合は、**セキュア ファイル転送**ツールを使用してください。懸念事項についてはサポート担当者にご相談ください。"; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "このスクリプトは、**ADFS 構成のみ** と **ランタイム トレース** の2つのシナリオをサポートしています。"; Bold = $false; Indent = $false }
            @{ Text = "**ADFS 構成のみ** は、静的な構成情報と関連するイベント ログを収集し、主に事象再現後の分析や既存の構成の確認に使用されます。"; Bold = $false; Indent = $true }
            @{ Text = "**ランタイム トレース** は、事象の再現が可能、かつ情報の採取が可能な問題のトラブルシューティングに使用します。以下のオプションで収集データを追加することもできます:
`t-***ネットワーク トレース*** : *既定で有効*
`t-***パフォーマンス カウンター*** : *既定で無効; パフォーマンス関連の問題にのみ必要*
`t-***LDAP トレース*** : *ADFS サーバーのみ; 既定で無効 - 弊社 Microsoft サポートから要求された場合のみ有効にしてください*
`t-***WAP トレース*** : *WAP サーバーのみ; 既定で無効 - アプリの公開に関するトラブルシューティングに使用*"; Bold = $false; Indent = $true }
            @{ Text = "*特に指示がない限り、既定のオプションを維持することをお勧めします"; Bold = $false; Indent = $true }
            @{ Text = "ファイル パスを入力するか、[参照] をクリックして収集データの保存先フォルダーを選択してください。選択した場所に十分な空き容量 (**4 GB** ～ **10 GB**) があり、書き込み権限があることを確認してください。"; Bold = $false; Indent = $true }
            @{ Text = "**OK** をクリックすると、スクリプトは構成情報を収集し、トレース ログの採取を準備します。採取準備が完了すると一時停止するので、追加のファーム ノードでトレース ログの採取を設定できます。"; Bold = $false; Indent = $true }
            @{ Text = "すべての AD FS サーバーでトレースの準備ができたら、'**CTRL + Y**' を押してデータのキャプチャを開始します。トレースを実行する各ノードでこの手順を繰り返してください。"; Bold = $false; Indent = $true }
            @{ Text = "トレースがアクティブであることが確認されたら、問題を再現してください。
再度 '**CTRL + Y**' を押してトレースを停止します。"; Bold = $false; Indent = $true }
            @{ Text = "完了すると、一時フォルダーに指定された保存先フォルダーへ単一の **.zip** ファイルとして圧縮、保存されます。"; Bold = $false; Indent = $true }
            @{ Text = "**重要:**
`t- ADFS の認証リクエストが少ない時間帯に情報採取を実行してください。
`t- このスクリプトは短い診断セッション向けです。長時間実行しないでください。
`t- セキュリティ イベント: ランタイム トレースで取得する期間のイベントに限定; **ADFS 構成のみ**を取得する場合は過去60分間のイベントを取得します。
`t- トレースは選択したパスの一時フォルダー内に書き込まれます (例: C:\tracing\temporary)。"; Bold = $false; Indent = $true }
        )
    }
    ES = @{
        WindowTitle      = "ADFS Recopilador de Trazas"
        ScenarioHeader   = "Escenario"
        ConfigOnly       = "Solo configuración"
        RuntimeTracing   = "Diagnóstico en tiempo real"
        OptionsHeader    = "Opciones"
        NetTraceLabel    = "Incluir captura de red"
        PerfLabel        = "Incluir contadores de rendimiento"
        AdvancedHeader   = "Opciones avanzadas"
        AdvancedWarning  = if (!$isproxy) { "Pueden provocar reinicios del servicio" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "Trazas LDAP" } else { "Trazas WAP" }
        DestFolder       = "Carpeta de destino"
        BrowseBtn        = "Examinar..."
        OkBtn            = "Aceptar"
        CancelBtn        = "Cancelar"
        FBTitle          = "Seleccionar carpeta"
        FBPrompt         = "Seleccione una carpeta de destino:"
        FBOk             = "Aceptar"
        FBCancel         = "Cancelar"
        FBNewFolder      = "Nueva carpeta"
        DescriptionParts = @(
            @{ Text = "Este script recopila información de diagnóstico del entorno ADFS, incluyendo detalles de configuración y ajustes relacionados de Windows."; Bold = $false; Indent = $false }
            @{ Text = "Los datos recopilados pueden contener información de identificación personal (PII) y/o datos sensibles, como (pero no limitado a) direcciones IP, nombres de equipos y nombres de usuario."; Bold = $false; Indent = $false }
            @{ Text = "Al compartir datos con Microsoft Support, se debe utilizar una herramienta de **transferencia segura de archivos**. Consulte este proceso con su profesional de soporte y plantee cualquier inquietud que pueda tener."; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "El script permite dos escenarios: **solo configuración** y **diagnóstico en tiempo real**."; Bold = $false; Indent = $false }
            @{ Text = "**Solo configuración** recopila información estática de configuración y registros de eventos relevantes. Se utiliza principalmente para análisis post mortem y para la validación de configuraciones existentes."; Bold = $false; Indent = $true }
            @{ Text = "**Diagnóstico en tiempo real** permite diagnosticar problemas que pueden reproducirse de forma activa. La recopilación de datos en este modo puede ampliarse mediante las siguientes opciones:
`t-***Captura de red*** : *habilitadas por defecto*
`t-***Contadores de rendimiento*** : *deshabilitados por defecto; necesarios solo para problemas de rendimiento*
`t-***Trazas LDAP*** : *solo en servidores ADFS; deshabilitadas por defecto; habilitar únicamente bajo solicitud de Microsoft Support*
`t-***Trazas WAP*** : *solo en servidores WAP; deshabilitadas por defecto; utilizar para el diagnóstico de publicación de aplicaciones*"; Bold = $false; Indent = $true }
            @{ Text = "*Salvo que se indique lo contrario, se recomienda mantener las opciones predeterminadas."; Bold = $false; Indent = $true }
            @{ Text = "Introduzca una ubicación o haga clic en Examinar para seleccionar una carpeta de destino para los datos recopilados. Asegúrese de que la ubicación seleccionada disponga de espacio libre suficiente (entre **4 GB** y **10 GB**) y de que cuenta con permisos de escritura"; Bold = $false; Indent = $true }
            @{ Text = "Una vez que haga clic en **Aceptar**, el script recopilará la información de configuración y preparará los registros de trazas. El proceso se pausará al finalizar la preparación, a la espera de nuevas acciones. Esta pausa permite duplicar el proceso de recolección de trazas en otros nodos ADFS/WAP."; Bold = $false; Indent = $true }
            @{ Text = "Cuando todos los sistemas estén preparados para la captura de trazas, presione '**CTRL + Y**' para iniciar la captura de datos. Repita este paso en cada nodo en el que desee capturar las trazas."; Bold = $false; Indent = $true }
            @{ Text = "El script confirmará cuando la captura está activa, momento en el cual podrá reproducir el problema.
Presione '**CTRL + Y**' nuevamente para detener la captura de datos."; Bold = $false; Indent = $true }
            @{ Text = "Al finalizar, la carpeta temporal se comprimirá en un único archivo **.zip** en la carpeta de destino especificada."; Bold = $false; Indent = $true }
            @{ Text = "**Importante:**
`t- Intente ejecutar la captura durante periodos de baja actividad de autenticación.
`t- El script está diseñado para sesiones de diagnóstico de corta duración; no debe ejecutarse durante periodos prolongados.
`t- Eventos de seguridad: se limitan a la duración de las trazas en tiempo de ejecución; en modo solo configuración, se incluyen únicamente los últimos 60 minutos.
`t- Las trazas se escriben en búferes circulares dentro de una carpeta temporal en la ruta seleccionada (por ejemplo, C:\tracing\temporary)."; Bold = $false; Indent = $true }
        )
    }
    FR = @{
        WindowTitle      = "Collecteur de Traces ADFS"
        ScenarioHeader   = "Scénario"
        ConfigOnly       = "Configuration uniquement"
        RuntimeTracing   = "Traçage en temps réel"
        OptionsHeader    = "Options"
        NetTraceLabel    = "Inclure les traces réseau"
        PerfLabel        = "Inclure les compteurs de performance"
        AdvancedHeader   = "Options avancées"
        AdvancedWarning  = if (!$isproxy) { "Peut entraîner des redémarrages de services" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "Traces LDAP" } else { "Traces WAP" }
        DestFolder       = "Dossier de destination"
        BrowseBtn        = "Parcourir..."
        OkBtn            = "OK"
        CancelBtn        = "Annuler"
        FBTitle          = "Sélectionner un dossier"
        FBPrompt         = "Sélectionnez un dossier de destination :"
        FBOk             = "OK"
        FBCancel         = "Annuler"
        FBNewFolder      = "Nouveau dossier"
        DescriptionParts = @(
            @{ Text = "Ce script collecte les données de diagnostic de votre environnement ADFS, y compris les détails de configuration et les paramètres Windows associés."; Bold = $false; Indent = $false }
            @{ Text = "Les données collectées peuvent contenir des informations personnelles identifiables (PII) et/ou des données sensibles, telles que (sans s'y limiter) les adresses IP, les noms de PC et les noms d'utilisateur."; Bold = $false; Indent = $false }
            @{ Text = "Lors du partage de données avec Microsoft Support, un outil de **Transfert Sécurisé de Fichiers** doit être utilisé - Discutez-en avec votre professionnel du support ainsi que de toute préoccupation."; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "Le script prend en charge deux scénarios : **Configuration uniquement** et **Traçage en temps réel**."; Bold = $false; Indent = $false }
            @{ Text = "**Configuration uniquement** collecte les informations de configuration statique et les journaux d'événements pertinents, principalement utilisé pour les scénarios post-mortem et la validation des configurations existantes."; Bold = $false; Indent = $true }
            @{ Text = "**Traçage en temps réel** permet de résoudre les problèmes pouvant être activement reproduits. La collecte de données est extensible avec les options suivantes :
`t-***Traces réseau*** : *activé par défaut*
`t-***Compteurs de performance*** : *désactivé par défaut ; nécessaire uniquement pour les problèmes de performance*
`t-***Traces LDAP*** : *serveurs ADFS uniquement ; désactivé par défaut - à activer uniquement sur demande de Microsoft Support*
`t-***Traces WAP*** : *serveurs WAP uniquement ; désactivé par défaut - utiliser pour résoudre les problèmes de publication d'applications*"; Bold = $false; Indent = $true }
            @{ Text = "*sauf instruction contraire, nous recommandons de conserver les options par défaut"; Bold = $false; Indent = $true }
            @{ Text = "Saisissez un chemin de fichier ou cliquez sur Parcourir pour sélectionner un dossier de destination. Assurez-vous que l'emplacement dispose d'un espace libre suffisant (entre **4 Go** et **10 Go**) et que vous disposez des autorisations d'écriture."; Bold = $false; Indent = $true }
            @{ Text = "En cliquant sur **OK**, le script collecte les informations de configuration et prépare les journaux de traces. Il se mettra en pause lorsque les préparations seront terminées. Cette pause vous permet de configurer le traçage sur des nœuds de ferme supplémentaires."; Bold = $false; Indent = $true }
            @{ Text = "Lorsque tous les systèmes sont configurés, appuyez sur '**CTRL + Y**' pour démarrer la capture des données. Répétez cette étape sur chaque nœud où vous souhaitez exécuter les traces."; Bold = $false; Indent = $true }
            @{ Text = "Le script confirmera que le traçage est actif et vous pourrez alors reproduire le problème.
Appuyez à nouveau sur '**CTRL + Y**' pour arrêter le traçage."; Bold = $false; Indent = $true }
            @{ Text = "À la fin, le dossier temporaire sera compressé en un seul fichier **.zip** dans le dossier de destination spécifié."; Bold = $false; Indent = $true }
            @{ Text = "**Important :**
`t- essayez d'exécuter la capture pendant les périodes de faible activité d'authentification.
`t- le script est conçu pour de courtes sessions de diagnostic - ne le laissez pas s'exécuter pendant de longues périodes.
`t- Événements de sécurité : limités à la durée du traçage en temps réel ; dernières 60 minutes en configuration uniquement
`t- les traces sont écrites dans des tampons circulaires dans un dossier temporaire au chemin sélectionné (ex. C:\tracing\temporary)."; Bold = $false; Indent = $true }
        )
    }
    ZH = @{
        WindowTitle      = "ADFS 日誌 收集程式"
        ScenarioHeader   = "情境"
        ConfigOnly       = "僅配置資訊"
        RuntimeTracing   = "執行階段追蹤"
        OptionsHeader    = "選項"
        NetTraceLabel    = "包含網路追蹤"
        PerfLabel        = "包含效能計數器"
        AdvancedHeader   = "進階選項"
        AdvancedWarning  = if (!$isproxy) { "可能導致服務重新啟動" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "LDAP 追蹤" } else { "WAP 追蹤" }
        DestFolder       = "目標資料夾"
        BrowseBtn        = "瀏覽..."
        OkBtn            = "確定"
        CancelBtn        = "取消"
        FBTitle          = "資料夾選擇"
        FBPrompt         = "請選擇目標資料夾:"
        FBOk             = "確定"
        FBCancel         = "取消"
        FBNewFolder      = "新增資料夾"
        DescriptionParts = @(
            @{ Text = "此指令碼會從您的 ADFS 環境收集診斷資料，包含配置詳細資訊和相關的 Windows 設定。"; Bold = $false; Indent = $false }
            @{ Text = "收集的資料可能包含個人識別資訊 (PII) 和/或敏感資料，例如 (但不限於) IP 位址、電腦名稱和使用者名稱。"; Bold = $false; Indent = $false }
            @{ Text = "與 Microsoft Support 共享資料時，必須使用**安全檔案傳輸**工具 - 請與您的支援專業人員討論此事以及您可能有的任何疑慮。"; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "此指令碼支援兩種情境：**僅配置資訊**和**執行階段追蹤**。"; Bold = $false; Indent = $false }
            @{ Text = "**僅配置資訊**收集靜態配置資訊和相關事件記錄，主要用於事後分析和驗證現有配置。"; Bold = $false; Indent = $true }
            @{ Text = "**執行階段追蹤**允許對可以主動復現的問題進行排解。資料收集可透過以下選項進行擴展：
`t-**網路追蹤** : 預設為啟用
`t-**效能計數器** : 預設為停用；僅用於效能相關問題
`t-**LDAP 追蹤** : 僅限 ADFS 伺服器；預設為停用 - 僅在 Microsoft Support 要求時啟用
`t-**WAP 追蹤** : 僅限 WAP 伺服器；預設為停用 - 用於排解應用程式發佈問題"; Bold = $false; Indent = $true }
            @{ Text = "*除非另有指示，否則建議保留預設選項"; Bold = $false; Indent = $true }
            @{ Text = "輸入檔案路徑或按一下 [瀏覽] 來選擇收集資料的目標資料夾。請確保選擇的位置有足夠的可用空間 (**4 GB** 至 **10 GB**) 且您擁有寫入權限。"; Bold = $false; Indent = $true }
            @{ Text = "按下 **確定** 後，指令碼會收集配置資訊並準備追蹤記錄。準備完成後會暫停，讓您能在額外的伺服器節點上設定追蹤。"; Bold = $false; Indent = $true }
            @{ Text = "當所有系統都已設定追蹤後，請按 '**CTRL + Y**' 開始擷取資料。在每個要執行追蹤的節點上重複此步驟。"; Bold = $false; Indent = $true }
            @{ Text = "指令碼會確認追蹤已啟動，然後您可以重現問題。
再次按 '**CTRL + Y**' 停止追蹤。"; Bold = $false; Indent = $true }
            @{ Text = "完成後，暫存資料夾會壓縮成單一的 **.zip** 檔案，儲存在指定的目標資料夾中。"; Bold = $false; Indent = $true }
            @{ Text = "**重要事項：**
`t- 請在驗證活動較少的時段執行擷取。
`t- 此指令碼適用於短時間診斷工作階段 - 請勿長時間執行。
`t- 安全性事件：限於執行階段追蹤的持續時間；僅配置時為過去 60 分鐘
`t- 追蹤會寫入所選路徑中暫存資料夾內的循環緩衝區 (例如 C:\tracing\temporary)。"; Bold = $false; Indent = $true }
        )
    }
    ZHS = @{
        WindowTitle      = "ADFS 跟踪收集器"
        ScenarioHeader   = "方案"
        ConfigOnly       = "仅配置"
        RuntimeTracing   = "运行时跟踪"
        OptionsHeader    = "选项"
        NetTraceLabel    = "包含网络跟踪"
        PerfLabel        = "包含性能计数器"
        AdvancedHeader   = "高级选项"
        AdvancedWarning  = if (!$isproxy) { "可能导致服务重启" } else { $null }
        AdvancedLabel    = if (!$isproxy) { "LDAP 跟踪" } else { "WAP 跟踪" }
        DestFolder       = "目标文件夹"
        BrowseBtn        = "浏览..."
        OkBtn            = "确定"
        CancelBtn        = "取消"
        FBTitle          = "选择文件夹"
        FBPrompt         = "请选择目标文件夹:"
        FBOk             = "确定"
        FBCancel         = "取消"
        FBNewFolder      = "新建文件夹"
        DescriptionParts = @(
            @{ Text = "此脚本从您的 ADFS 环境收集诊断数据，包括配置详细信息和相关的 Windows 设置。"; Bold = $false; Indent = $false }
            @{ Text = "收集的数据可能包含个人身份信息 (PII) 和/或敏感数据，例如（但不限于）IP 地址、计算机名称和用户名。"; Bold = $false; Indent = $false }
            @{ Text = "与 Microsoft Support 共享数据时，必须使用**安全文件传输**工具 - 请与您的支持专业人员讨论此事以及您可能有的任何疑虑。"; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "此脚本支持两种方案：**仅配置**和**运行时跟踪**。"; Bold = $false; Indent = $false }
            @{ Text = "**仅配置**收集静态配置信息和相关事件日志，主要用于事后分析和验证现有配置。"; Bold = $false; Indent = $true }
            @{ Text = "**运行时跟踪**允许对可以主动重现的问题进行故障排除。数据收集可通过以下选项进行扩展：
`t-**网络跟踪** : 默认启用
`t-**性能计数器** : 默认禁用；仅用于性能相关问题
`t-**LDAP 跟踪** : 仅限 ADFS 服务器；预设为 禁用 - 仅在 Microsoft Support 要求时启用
`t-**WAP 跟踪** : 仅限 WAP 服务器；预设为禁用 - 用于排查应用程序发布问题"; Bold = $false; Indent = $true }
            @{ Text = "*除非另有指示，否则建议保留预设为选项"; Bold = $false; Indent = $true }
            @{ Text = "输入文件路径或单击 [浏览] 来选择收集数据的目标文件夹。请确保所选位置有足够的可用空间（**4 GB** 至 **10 GB**）且您拥有写入权限。"; Bold = $false; Indent = $true }
            @{ Text = "单击**确定**后，脚本会收集配置信息并准备跟踪日志。准备完成后会暂停，让您能在其他服务器场节点上设置跟踪。"; Bold = $false; Indent = $true }
            @{ Text = "当所有系统都已设置跟踪后，请按 '**CTRL + Y**' 开始捕获数据。在每个要运行跟踪的节点上重复此步骤。"; Bold = $false; Indent = $true }
            @{ Text = "脚本会确认跟踪已激活，然后您可以重现问题。
再次按 '**CTRL + Y**' 停止跟踪。"; Bold = $false; Indent = $true }
            @{ Text = "完成后，临时文件夹会压缩成单个 **.zip** 文件，保存在指定的目标文件夹中。"; Bold = $false; Indent = $true }
            @{ Text = "**重要事项：**
`t- 请在身份验证活动较少的时段执行捕获。
`t- 此脚本适用于短时间诊断会话 - 请勿长时间运行。
`t- 安全事件：限于运行时跟踪的持续时间；仅配置时为过去 60 分钟
`t- 跟踪会写入所选路径中临时文件夹内的循环缓冲区（例如 C:\tracing\temporary）。"; Bold = $false; Indent = $true }
        )
    }
    AR = @{
        WindowTitle = "أداة جمع بيانات AD FS "
        ScenarioHeader = "السيناريو"
        ConfigOnly = "الإعدادات فقط"
        RuntimeTracing = "تتبع أثناء التشغيل"
        OptionsHeader = "الخيارات"
        NetTraceLabel = "جمع بيانات اتصال الشبكة"
        PerfLabel = "جمع بيانات الأداء"
        AdvancedHeader = "خيارات متقدمة"
        AdvancedWarning = if (!$IsProxy) { "قد يتم إعادة تشغيل الخدمات" } else { $null }
        AdvancedLabel = if (!$IsProxy) { "جمع بيانات LDAP " } else { "جمع بيانات WAP " }
        DestFolder = "المجلد"
        BrowseBtn = "استعراض..."
        OkBtn = "موافق"
        CancelBtn = "إلغاء الأمر"
        FBTitle = "تحديد مجلد"
        FBPrompt = "حدد المجلد:"
        FBOk = "موافق"
        FBCancel = "إلغاء الأمر"
        FBNewFolder = "مجلد جديد"

        DescriptionParts = @(
            @{ Text = "تجمع هذه الأداة بيانات تشخيصية من بيئة AD FS بما في ذلك الإعدادات وإعدادات Windows ذات الصلة."; Bold = $false; Indent = $false }
            @{ Text = "قد تتضمن البيانات التي يتم جمعها معلومات تعريف شخصية (PII) و/أو بيانات حساسة، مثل عناوين IP وأسماء الأجهزة وأسماء المستخدمين."; Bold = $false; Indent = $false }
            @{ Text = "عند مشاركة البيانات مع Microsoft Support، استخدم وسيلة النقل الآمن للملفات. ناقش ذلك مع مهندس الدعم وأبلغه بأي مخاوف لديك."; Bold = $false; Indent = $false }
            @{ Text = "___"; Bold = $false; Indent = $false}
            @{ Text = "تدعم هذه الأداة سيناريوهين: **بيانات الإعدادات فقط** أو **جمع البيانات أثناء التشغيل**."; Bold = $false; Indent = $false }
            @{ Text = "**بيانات الإعدادات فقط**: يجمع بيانات الإعدادات الحالية وسجلات الأحداث ذات الصلة. يُستخدم هذا الخيار عادةً للمراجعة بعد حدوث المشكلة أو للتحقق من الإعدادات."; Bold = $false; Indent = $true }
            @{ Text = "**جمع البيانات أثناء التشغيل**: يُستخدم عند إمكانية تكرار المشكلة. يمكن توسيع نطاق جمع البيانات باستخدام الخيارات التالية:
`t- ***جمع بيانات اتصال الشبكة***: *مُفعّل بشكل افتراضي*
`t- ***جمع بيانات الأداء***: *غير مُفعّل بشكل افتراضي؛ استخدمه فقط لمشاكل الأداء (Performance)*
`t- ***جمع بيانات LDAP ***: *لخوادم AD FS فقط؛ غير مُفعّل بشكل افتراضي، قم بتفعيله عند الطلب من قبل Microsoft Support فقط*
`t- ***جمع بيانات WAP ***: *لخوادم WAP فقط؛ غير مُفعّل بشكل افتراضي، استخدمه عند تتبع مشاكل نشر التطبيقات*"; Bold = $false; Indent = $true }
            @{ Text = "*نوصي باستخدام الخيارات الافتراضية ما لم يُطلب منك غير ذلك. *"; Bold = $false; Indent = $true }
            @{ Text = "أدخل مسار المجلد، أو انقر فوق [استعراض] لتحديد المجلد الذي سيتم حفظ البيانات فيه. تأكد من توفر مساحة كافية على القرص (من **4 GB ** إلى **10 GB **) ومن امتلاك صلاحيات الكتابة والحفظ على هذا المجلد."; Bold = $false; Indent = $true }
            @{ Text = "بعد النقر على **موافق**، تجمع الأداة بيانات الإعدادات وتقوم بتجهيز سجلات التتبع. عند اكتمال تجهيز النظام لبدء جمع البيانات ستتوقف الأداة مؤقتًا لتتمكن من تشغيل الأداة بنفس الإعدادات على خوادم ADFS الأخرى ."; Bold = $false; Indent = $true }
            @{ Text = "عندما تصبح جميع خوادم ADFS جاهزة، اضغط '** Ctrl+Y **' لبدء جمع البيانات. كرر هذه الخطوة على كل خادم ADFS تريد جمع بيانات التتبع منه."; Bold = $false; Indent = $true }
            @{ Text = "ستظهر الأداة أن جمع البيانات قد بدأ. قم بتكرار المشكلة.
اضغط '** Ctrl+Y **' مرة أخرى لإيقاف جمع البيانات."; Bold = $false; Indent = $true }
            @{ Text = "عند الانتهاء، سيتم ضغط المجلد المؤقت في ملف مضغوط ** .zip ** واحد داخل المجلد المحدد."; Bold = $false; Indent = $true }
            @{ Text = "**هام:**
`t- حاول جمع البيانات خلال الفترات التي يكون فيها نشاط المستخدمين منخفضا.
`t- هذه الأداة مخصصة لجمع البيانات خلال فترة قصيرة؛ لا تتركها قيد التشغيل لفترة طويلة.
`t- سجلات أحداث الأمان: يتم تجميع السجلات خلال فترة التشغيل فقط، أو لآخر 60 دقيقة عند استخدام وضع بيانات الإعدادات فقط.
`t- يتم جمع البيانات بطريقة تدويرية (circular) داخل مجلد مؤقت ضمن المسار المحدد، مثل: C:\tracing\temporary ."; Bold = $false; Indent = $true }
        )
    }
}
}
#endregion Localization
##########################################################################
#region UI
function Test-PathFormat {
    param (
        $path
    )
    # Regular expression to match a valid filesystem path format: local (C:\...), UNC (\\server\share\...) or relative (.\ or ..\)
    # keep in sync with the ValidateScript of the -Path parameter
    $filepathreg = '^(?:[a-zA-Z]:\\|\\\\[^<>:"/\\|?*]+\\[^<>:"/\\|?*]+(?:\\|$)|\.{1,2}\\)([^<>:"\\|?*]+\\)*[^<>:"\\|?*]*$'
    return [regex]::IsMatch($path, $filepathreg)
}

#region Folder Browser Dialog (Server Core compatible)
function Show-FolderBrowserDialog {
    <#
    .SYNOPSIS
        WPF TreeView-based folder browser using System.IO.
        Works on Server Core where FolderBrowserDialog fails.
    #>
    param(
        [string]$InitialPath,
        [string]$DialogTitle    = 'Select Folder',
        [string]$Prompt         = 'Select a destination folder:',
        [string]$OkLabel        = 'OK',
        [string]$CancelLabel    = 'Cancel',
        [string]$NewFolderLabel = 'New Folder'
    )

    $fbXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="_TITLE_" Width="440" Height="400"
        WindowStartupLocation="CenterOwner" ShowInTaskbar="False"
        ResizeMode="CanResizeWithGrip" Background="#F3F3F3"
        FontFamily="Segoe UI" FontSize="13">
    <Window.Resources>
        <!-- Folder icon geometry -->
        <StreamGeometry x:Key="FolderIcon">M2,4 L2,18 L22,18 L22,7 L12,7 L10,4 Z</StreamGeometry>

        <!-- Primary button style (OK) — matches Run Dialog -->
        <Style x:Key="FBPrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="#0078D4"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#106EBE"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#005A9E"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="border" Property="Background" Value="#CCE4F7"/>
                                <Setter Property="Foreground" Value="#99BFDF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- TreeViewItem style with folder icon -->
        <Style TargetType="TreeViewItem">
            <Style.Resources>
                <!-- Override system selection colours so highlighted items stay readable -->
                <SolidColorBrush x:Key="{x:Static SystemColors.HighlightBrushKey}" Color="#CCE4F7"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.HighlightTextBrushKey}" Color="#1A1A1A"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightBrushKey}" Color="#E5E5E5"/>
                <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightTextBrushKey}" Color="#1A1A1A"/>
            </Style.Resources>
            <Setter Property="Padding" Value="2,1"/>
            <Setter Property="Margin" Value="0,1"/>
            <Setter Property="HeaderTemplate">
                <Setter.Value>
                    <DataTemplate>
                        <StackPanel Orientation="Horizontal">
                            <Path Data="{StaticResource FolderIcon}" Fill="#FFD75E" Stroke="#C4A63A"
                                  StrokeThickness="0.8" Width="18" Height="14" Stretch="Uniform"
                                  Margin="0,0,6,0" VerticalAlignment="Center"/>
                            <TextBlock Text="{Binding}" VerticalAlignment="Center"/>
                        </StackPanel>
                    </DataTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>
    <Grid Margin="12">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBlock x:Name="FBPrompt" Grid.Row="0" Text="_PROMPT_" FontWeight="SemiBold"
                   Foreground="#1A1A1A" Margin="0,0,0,8"/>
        <Border Grid.Row="1" Background="White" CornerRadius="4"
                BorderBrush="#E1E1E1" BorderThickness="1" Margin="0,0,0,8">
            <TreeView x:Name="FolderTree" Background="Transparent"
                      BorderThickness="0" Padding="4"/>
        </Border>
        <DockPanel Grid.Row="2">
            <Button x:Name="NewFolderBtn" Content="_NEWFOLDER_" Height="30" FontSize="13"
                    Padding="12,5" Background="White" BorderBrush="#E1E1E1" IsEnabled="False"
                    DockPanel.Dock="Left"/>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                <Button x:Name="OkBtn" Content="_OK_" Width="90" Height="30" Margin="0,0,8,0"
                        IsEnabled="False" Style="{StaticResource FBPrimaryButton}"/>
                <Button x:Name="CancelBtn" Content="_CANCEL_" Width="90" Height="30" FontSize="13"
                        Background="White" BorderBrush="#E1E1E1"/>
            </StackPanel>
        </DockPanel>
    </Grid>
</Window>
"@

    # Replace placeholders with localised text (avoids XAML-escaping issues)
    $fbXaml = $fbXaml -replace '_TITLE_',     [System.Security.SecurityElement]::Escape($DialogTitle)
    $fbXaml = $fbXaml -replace '_PROMPT_',    [System.Security.SecurityElement]::Escape($Prompt)
    $fbXaml = $fbXaml -replace '_OK_',        [System.Security.SecurityElement]::Escape($OkLabel)
    $fbXaml = $fbXaml -replace '_CANCEL_',    [System.Security.SecurityElement]::Escape($CancelLabel)
    $fbXaml = $fbXaml -replace '_NEWFOLDER_', [System.Security.SecurityElement]::Escape($NewFolderLabel)

    $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($fbXaml))
    $fbWindow = [System.Windows.Markup.XamlReader]::Load($reader)
    $reader.Close()

    $tree         = $fbWindow.FindName("FolderTree")
    $okBtn        = $fbWindow.FindName("OkBtn")
    $cancelBtn    = $fbWindow.FindName("CancelBtn")
    $newFolderBtn = $fbWindow.FindName("NewFolderBtn")

    $script:fbResult       = $null
    $script:fbCommitRename = $null
    $script:fbRenameTB     = $null

    # --- Helper: create a TreeViewItem with a hidden dummy child for the expand arrow ---
    function New-FolderNode([string]$folderPath, [string]$displayName) {
        $node = New-Object System.Windows.Controls.TreeViewItem
        $node.Header = $displayName
        $node.Tag    = $folderPath
        # Invisible placeholder so the expander arrow appears
        $dummy = New-Object System.Windows.Controls.TreeViewItem
        $dummy.Visibility = [System.Windows.Visibility]::Collapsed
        [void]$node.Items.Add($dummy)
        return $node
    }

    # --- Populate drive roots ---
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        if ($drv.IsReady) {
            $label = if ($drv.VolumeLabel) {
                "$($drv.Name.TrimEnd('\'))  [$($drv.VolumeLabel)]"
            } else { $drv.Name.TrimEnd('\') }
            [void]$tree.Items.Add((New-FolderNode $drv.Name $label))
        }
    }

    # --- Lazy-load subfolders on expand ---
    $tree.AddHandler(
        [System.Windows.Controls.TreeViewItem]::ExpandedEvent,
        [System.Windows.RoutedEventHandler]{
            param($sender, $e)
            $item = $e.OriginalSource
            if ($item -isnot [System.Windows.Controls.TreeViewItem]) { return }
            # Check if first child is the collapsed dummy placeholder
            if ($item.Items.Count -eq 1 -and
                $item.Items[0] -is [System.Windows.Controls.TreeViewItem] -and
                $item.Items[0].Visibility -eq [System.Windows.Visibility]::Collapsed) {

                $item.Items.Clear()
                try {
                    foreach ($dir in [System.IO.Directory]::GetDirectories($item.Tag)) {
                        $attr = [System.IO.File]::GetAttributes($dir)
                        if ($attr -band [System.IO.FileAttributes]::Hidden)   { continue }
                        if ($attr -band [System.IO.FileAttributes]::System)   { continue }
                        $name = [System.IO.Path]::GetFileName($dir)
                        [void]$item.Items.Add((New-FolderNode $dir $name))
                    }
                } catch {
                    # Access denied or other I/O error — leave node empty
                }
            }
        }
    )

    # --- Update selection tracking ---
    $tree.Add_SelectedItemChanged({
        param($sender, $e)
        # Commit any in-progress rename before switching selection
        if ($script:fbCommitRename) { & $script:fbCommitRename }
        $sel = $e.NewValue
        if ($sel -is [System.Windows.Controls.TreeViewItem] -and $sel.Tag) {
            $script:fbSelectedPath = $sel.Tag
            $okBtn.IsEnabled       = $true
            $newFolderBtn.IsEnabled = $true
        }
    })

    # --- New Folder ---
    $newFolderBtn.Add_Click({
        $parentItem = $tree.SelectedItem
        if (-not $parentItem -or -not $parentItem.Tag) { return }
        $parentPath = $parentItem.Tag

        # Determine a unique default name
        $baseName = 'New Folder'
        $newName  = $baseName
        $counter  = 2
        while (Test-Path (Join-Path $parentPath $newName)) {
            $newName = "$baseName ($counter)"
            $counter++
        }
        $newPath = Join-Path $parentPath $newName

        try {
            [void](New-Item -Path $newPath -ItemType Directory -ErrorAction Stop)
        } catch {
            [System.Windows.MessageBox]::Show(
                $_.Exception.Message, 'Error',
                [System.Windows.MessageBoxButton]::OK,
                [System.Windows.MessageBoxImage]::Error) | Out-Null
            return
        }

        # Ensure parent node children are loaded (expand it)
        $parentItem.IsExpanded = $true
        # Force re-population if the dummy placeholder was already cleared
        $exists = $false
        foreach ($child in $parentItem.Items) {
            if ($child.Tag -eq $newPath) { $exists = $true; break }
        }
        if (-not $exists) {
            $newNode = New-FolderNode $newPath $newName
            [void]$parentItem.Items.Add($newNode)
        } else {
            $newNode = $parentItem.Items | Where-Object { $_.Tag -eq $newPath } | Select-Object -First 1
        }

        # Select the new folder and put it into rename/edit mode
        $newNode.IsSelected = $true
        $newNode.BringIntoView()
        $script:fbSelectedPath = $newPath

        # Inline rename via a TextBox overlay
        $script:fbRenameNode       = $newNode
        $script:fbRenameOrigHeader = $newNode.HeaderTemplate
        $script:fbRenameParentPath = $parentPath
        $script:fbRenameOrigName   = $newName
        $script:fbRenameOrigPath   = $newPath

        $newNode.HeaderTemplate = $null
        $script:fbRenameTB = New-Object System.Windows.Controls.TextBox
        $script:fbRenameTB.Text = $newName
        $script:fbRenameTB.SelectAll()
        $script:fbRenameTB.MinWidth = 120
        $newNode.Header = $script:fbRenameTB
        $script:fbRenameTB.Focus() | Out-Null

        $script:fbCommitRename = {
            if ($null -eq $script:fbRenameTB) { return }
            $finalName = $script:fbRenameTB.Text.Trim()
            if (-not $finalName -or $finalName -match '[\\/:*?"<>|]') {
                $finalName = $script:fbRenameOrigName
            }
            $finalPath = Join-Path $script:fbRenameParentPath $finalName
            if ($finalPath -ne $script:fbRenameOrigPath -and (Test-Path $script:fbRenameOrigPath)) {
                try {
                    Rename-Item -Path $script:fbRenameOrigPath -NewName $finalName -ErrorAction Stop
                } catch {
                    $finalName = $script:fbRenameOrigName
                    $finalPath = $script:fbRenameOrigPath
                }
            }
            $script:fbRenameNode.HeaderTemplate = $script:fbRenameOrigHeader
            $script:fbRenameNode.Header = $finalName
            $script:fbRenameNode.Tag    = $finalPath
            $script:fbSelectedPath      = $finalPath
            $script:fbRenameTB          = $null   # prevent re-entry
            $script:fbCommitRename      = $null   # clear so guard checks don't re-invoke
        }

        $script:fbRenameTB.Add_KeyDown({
            param($s, $ev)
            if ($ev.Key -eq [System.Windows.Input.Key]::Return) {
                & $script:fbCommitRename
                $ev.Handled = $true
            } elseif ($ev.Key -eq [System.Windows.Input.Key]::Escape) {
                $script:fbRenameTB.Text = $script:fbRenameOrigName
                & $script:fbCommitRename
                $ev.Handled = $true
            }
        })
        $script:fbRenameTB.Add_LostFocus({ if ($script:fbCommitRename) { & $script:fbCommitRename } })
    })

    # --- OK / Cancel ---
    $okBtn.Add_Click({
        # Commit any in-progress rename before closing
        if ($script:fbCommitRename) { & $script:fbCommitRename }
        $script:fbResult = $script:fbSelectedPath
        $fbWindow.DialogResult = $true
    })
    $cancelBtn.Add_Click({
        $fbWindow.DialogResult = $false
    })

    # Pre-fill selection if valid
    if ($InitialPath -and (Test-Path $InitialPath -PathType Container)) {
        $script:fbSelectedPath = $InitialPath
        $okBtn.IsEnabled       = $true
    }

    $fbWindow.Owner = $Window

    # Match main window font/direction for current language (the main window already has the right font, see $setLanguage)
    $fbWindow.FontFamily    = $Window.FontFamily
    $fbWindow.FlowDirection = $Window.FlowDirection

    $result = $fbWindow.ShowDialog()
    if ($result) { return $script:fbResult } else { return $null }
}
#endregion

#region Hyperlink Helper
function New-ClickableHyperlink {
    param(
        [Parameter(Mandatory)][string]$Url,
        [string]$DisplayText
    )
    if ([string]::IsNullOrEmpty($DisplayText)) { $DisplayText = $Url }
    $run = New-Object System.Windows.Documents.Run($DisplayText)
    $hyperlink = New-Object System.Windows.Documents.Hyperlink($run)
    $hyperlink.NavigateUri = [Uri]$Url
    $hyperlink.Foreground  = [System.Windows.Media.Brushes]::Blue
    $hyperlink.Add_RequestNavigate({
        param($s, $e)
        Start-Process $e.Uri.AbsoluteUri
        $e.Handled = $true
    })
    return $hyperlink
}

function Add-TextBlockInlines {
    <#
    .SYNOPSIS
        Adds Run/Hyperlink inlines to a TextBlock, supporting:
        - URLs              → clickable Hyperlinks
        - ***text***        → Bold + Italic
        - **text**          → Bold
        - *text*            → Italic
        The -Bold switch sets the baseline weight for the entire part.
    #>
    param(
        [Parameter(Mandatory)][System.Windows.Controls.TextBlock]$TextBlock,
        [Parameter(Mandatory)][string]$Text,
        [switch]$Bold
    )

    # Helper: emit Runs for a text fragment, applying *-based formatting + optional underline
    $emitRuns = {
        param([string]$fragment, [bool]$isBold, [bool]$isUnderline)
        # Split on  ***bold+italic***  **bold**  *italic*
        $parts = [regex]::Split($fragment, '(\*{1,3})(.+?)\1')
        $idx = 0
        while ($idx -lt $parts.Count) {
            if ($idx + 2 -lt $parts.Count -and $parts[$idx + 1] -match '^\*{1,3}$') {
                # plain text before the marker
                if ($parts[$idx].Length -gt 0) {
                    $run = New-Object System.Windows.Documents.Run($parts[$idx])
                    if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                    [void]$TextBlock.Inlines.Add($run)
                }
                # formatted content
                $marker  = $parts[$idx + 1]
                $content = $parts[$idx + 2]
                $run = New-Object System.Windows.Documents.Run($content)
                if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                switch ($marker.Length) {
                    3 { $run.FontWeight = [System.Windows.FontWeights]::Bold
                        $run.FontStyle  = [System.Windows.FontStyles]::Italic }
                    2 { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    1 { $run.FontStyle  = [System.Windows.FontStyles]::Italic
                        if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold } }
                }
                [void]$TextBlock.Inlines.Add($run)
                $idx += 3
            }
            else {
                if ($parts[$idx].Length -gt 0) {
                    $run = New-Object System.Windows.Documents.Run($parts[$idx])
                    if ($isBold) { $run.FontWeight = [System.Windows.FontWeights]::Bold }
                    if ($isUnderline) { $run.TextDecorations = [System.Windows.TextDecorations]::Underline }
                    [void]$TextBlock.Inlines.Add($run)
                }
                $idx++
            }
        }
    }

    # Step 1: split on URLs
    $urlSegments = [regex]::Split($Text, '(https?://[^\s]+)')
    foreach ($seg in $urlSegments) {
        if ($seg -match '^https?://') {
            [void]$TextBlock.Inlines.Add((New-ClickableHyperlink -Url $seg))
        }
        elseif ($seg.Length -gt 0) {
            # Step 2: split on _underline_ (outer layer — content may contain * markup)
            $uParts = [regex]::Split($seg, '(?<!\w)_(.+?)_(?!\w)')
            # produces: [plain, underlinedContent, plain, underlinedContent, ...]
            for ($u = 0; $u -lt $uParts.Count; $u++) {
                if ($uParts[$u].Length -eq 0) { continue }
                $isUnderline = ($u % 2 -eq 1)
                & $emitRuns $uParts[$u] $Bold.IsPresent $isUnderline
            }
        }
    }
}

function New-TextBlockPanel {
    <#
    .SYNOPSIS
        Populates a StackPanel from an array of @{Text; Bold; Indent} parts.
        Numbered items with Indent=$true get a hanging-indent layout.
        The first part whose Bold=$true and that has a following Bold part
        are rendered as header + subtitle with a separator line underneath.
    #>
    param(
        [Parameter(Mandatory)][System.Windows.Controls.StackPanel]$Panel,
        [Parameter(Mandatory)][array]$Parts
    )
    $Panel.Children.Clear()

    # --- Detect header block (leading Bold parts) ---
    $headerCount = 0
    foreach ($p in $Parts) { if ($p.Bold) { $headerCount++ } else { break } }

    if ($headerCount -ge 2) {
        # Title + subtitle in one TextBlock
        $headerBlock = New-Object System.Windows.Controls.TextBlock
        $headerBlock.TextWrapping = [System.Windows.TextWrapping]::Wrap
        $titleRun = New-Object System.Windows.Documents.Run($Parts[0].Text)
        $titleRun.FontWeight = [System.Windows.FontWeights]::Bold
        $titleRun.FontSize = 15
        [void]$headerBlock.Inlines.Add($titleRun)
        for ($h = 1; $h -lt $headerCount; $h++) {
            [void]$headerBlock.Inlines.Add((New-Object System.Windows.Documents.LineBreak))
            $subRun = New-Object System.Windows.Documents.Run($Parts[$h].Text)
            $subRun.FontWeight = [System.Windows.FontWeights]::Bold
            [void]$headerBlock.Inlines.Add($subRun)
        }
        [void]$Panel.Children.Add($headerBlock)

        # Separator line
        $sep = New-Object System.Windows.Controls.Border
        $sep.Height = 1
        $sep.Background = New-Object System.Windows.Media.SolidColorBrush(
            [System.Windows.Media.Color]::FromRgb(0xE1, 0xE1, 0xE1))
        $sep.Margin = [System.Windows.Thickness]::new(0, 10, 0, 6)
        [void]$Panel.Children.Add($sep)

        $startIndex = $headerCount
    }
    else {
        $startIndex = 0
    }

    # --- Body parts ---
    for ($i = $startIndex; $i -lt $Parts.Count; $i++) {
        $part = $Parts[$i]
        $numMatch = [regex]::Match($part.Text, '^(\d+\.)\s+')

        # Horizontal rule: text is exactly three (or more) underscores
        if ($part.Text -match '^\s*_{3,}\s*$') {
            $hr = New-Object System.Windows.Controls.Border
            $hr.Height = 1
            $hr.Background = New-Object System.Windows.Media.SolidColorBrush(
                [System.Windows.Media.Color]::FromRgb(0xE1, 0xE1, 0xE1))
            $hr.Margin = [System.Windows.Thickness]::new(0, 10, 0, 6)
            [void]$Panel.Children.Add($hr)
            continue
        }

        if ($part.Indent -and $numMatch.Success) {
            # Numbered item with hanging indent
            $grid = New-Object System.Windows.Controls.Grid
            $col0 = New-Object System.Windows.Controls.ColumnDefinition
            $col0.Width          = [System.Windows.GridLength]::Auto
            $col0.SharedSizeGroup = "BulletNum"
            $col1 = New-Object System.Windows.Controls.ColumnDefinition
            $col1.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star)
            [void]$grid.ColumnDefinitions.Add($col0)
            [void]$grid.ColumnDefinitions.Add($col1)
            $grid.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)

            $numBlock = New-Object System.Windows.Controls.TextBlock
            $numBlock.Text   = $numMatch.Groups[1].Value
            $numBlock.Margin = [System.Windows.Thickness]::new(0, 0, 8, 0)
            [System.Windows.Controls.Grid]::SetColumn($numBlock, 0)
            [void]$grid.Children.Add($numBlock)

            $textBlock = New-Object System.Windows.Controls.TextBlock
            $textBlock.TextWrapping = [System.Windows.TextWrapping]::Wrap
            Add-TextBlockInlines -TextBlock $textBlock -Text $part.Text.Substring($numMatch.Length) -Bold:$part.Bold
            [System.Windows.Controls.Grid]::SetColumn($textBlock, 1)
            [void]$grid.Children.Add($textBlock)

            [void]$Panel.Children.Add($grid)
        }
        elseif ($part.Indent) {
            # Indented continuation (no number)
            $grid = New-Object System.Windows.Controls.Grid
            $col0 = New-Object System.Windows.Controls.ColumnDefinition
            $col0.Width          = [System.Windows.GridLength]::Auto
            $col0.SharedSizeGroup = "BulletNum"
            $col1 = New-Object System.Windows.Controls.ColumnDefinition
            $col1.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star)
            [void]$grid.ColumnDefinitions.Add($col0)
            [void]$grid.ColumnDefinitions.Add($col1)
            $grid.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)

            $spacer = New-Object System.Windows.Controls.TextBlock
            $spacer.Margin = [System.Windows.Thickness]::new(0, 0, 8, 0)
            [System.Windows.Controls.Grid]::SetColumn($spacer, 0)
            [void]$grid.Children.Add($spacer)

            $tb = New-Object System.Windows.Controls.TextBlock
            $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
            Add-TextBlockInlines -TextBlock $tb -Text $part.Text -Bold:$part.Bold
            [System.Windows.Controls.Grid]::SetColumn($tb, 1)
            [void]$grid.Children.Add($tb)

            [void]$Panel.Children.Add($grid)
        }
        else {
            # Regular paragraph
            $tb = New-Object System.Windows.Controls.TextBlock
            $tb.TextWrapping = [System.Windows.TextWrapping]::Wrap
            $tb.Margin = [System.Windows.Thickness]::new(0, 8, 0, 0)
            Add-TextBlockInlines -TextBlock $tb -Text $part.Text -Bold:$part.Bold
            [void]$Panel.Children.Add($tb)
        }
    }
}
#endregion

#region EULA
$EULARegPath = 'Software\Microsoft\CESDiagnosticTools'   # relative to HKCU
$EULARegName = "AdfsEULAAccept"

function Test-EULAAccepted {
    $val = Get-RegistryValue -Hive ([Microsoft.Win32.Registry]::CurrentUser) -SubKey $EULARegPath -Name $EULARegName
    return ($null -ne $val -and [int]$val -ne 0)
}

function Set-EULAAccepted {
    param([bool]$Accepted)
    #CreateSubKey creates the key if needed, or opens the existing one
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($EULARegPath)
    try { $key.SetValue($EULARegName, [int]$Accepted, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $key.Dispose() }
}

function Show-EULADialog {

$eulaParts = @(
    @{ Text = "MICROSOFT SOFTWARE LICENSE TERMS"; Bold = $true }
    @{ Text = "Microsoft Diagnostic Scripts and Utilities"; Bold = $true }
    @{ Text = "These license terms are an agreement between you and Microsoft Corporation (or one of its affiliates). IF YOU COMPLY WITH THESE LICENSE TERMS, YOU HAVE THE RIGHTS BELOW. BY USING THE SOFTWARE, YOU ACCEPT THESE TERMS."; Bold = $false }
    @{ Text = "1. INSTALLATION AND USE RIGHTS. Subject to the terms and restrictions set forth in this license, Microsoft Corporation (`"Microsoft`") grants you (`"Customer`" or `"you`") a non-exclusive, non-assignable, fully paid-up license to use and reproduce the script or utility provided under this license (the `"Software`"), solely for Customer's internal business purposes, to help Microsoft troubleshoot issues with one or more Microsoft products, provided that such license to the Software does not include any rights to other Microsoft technologies (such as products or services). `"Use`" means to copy, install, execute, access, display, run or otherwise interact with the Software."; Bold = $false; Indent = $true }
    @{ Text = "You may not sublicense the Software or any use of it through distribution, network access, or otherwise. Microsoft reserves all other rights not expressly granted herein, whether by implication, estoppel or otherwise. You may not reverse engineer, decompile or disassemble the Software, or otherwise attempt to derive the source code for the Software, except and to the extent required by third party licensing terms governing use of certain open source components that may be included in the Software, or remove, minimize, block, or modify any notices of Microsoft or its suppliers in the Software. Neither you nor your representatives may use the Software provided hereunder: (i) in a way prohibited by law, regulation, governmental order or decree; (ii) to violate the rights of others; (iii) to try to gain unauthorized access to or disrupt any service, device, data, account or network; (iv) to distribute spam or malware; (v) in a way that could harm Microsoft's IT systems or impair anyone else's use of them; (vi) in any application or situation where use of the Software could lead to the death or serious bodily injury of any person, or to physical or environmental damage; or (vii) to assist, encourage or enable anyone to do any of the above."; Bold = $false; Indent = $true }
    @{ Text = "2. DATA. Customer owns all rights to data that it may elect to share with Microsoft through using the Software. You can learn more about data collection and use in the help documentation and the privacy statement at https://aka.ms/privacy . Your use of the Software operates as your consent to these practices."; Bold = $false; Indent = $true }
    @{ Text = "3. FEEDBACK. If you give feedback about the Software to Microsoft, you grant to Microsoft, without charge, the right to use, share and commercialize your feedback in any way and for any purpose. You will not provide any feedback that is subject to a license that would require Microsoft to license its software or documentation to third parties due to Microsoft including your feedback in such software or documentation."; Bold = $false; Indent = $true }
    @{ Text = "4. EXPORT RESTRICTIONS. Customer must comply with all domestic and international export laws and regulations that apply to the Software, which include restrictions on destinations, end users, and end use. For further information on export restrictions, visit https://aka.ms/exporting ."; Bold = $false; Indent = $true }
    @{ Text = "5. REPRESENTATIONS AND WARRANTIES. Customer will comply with all applicable laws under this agreement, including in the delivery and use of all data. Customer or a designee agreeing to these terms on behalf of an entity represents and warrants that it (i) has the full power and authority to enter into and perform its obligations under this agreement, (ii) has full power and authority to bind its affiliates or organization to the terms of this agreement, and (iii) will secure the permission of the other party prior to providing any source code in a manner that would subject the other party's intellectual property to any other license terms or require the other party to distribute source code to any of its technologies."; Bold = $false; Indent = $true }
    @{ Text = "6. DISCLAIMER OF WARRANTY. THE SOFTWARE IS PROVIDED `"AS IS,`" WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL MICROSOFT OR ITS LICENSORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THE SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."; Bold = $false; Indent = $true }
    @{ Text = "7. LIMITATION ON AND EXCLUSION OF DAMAGES. IF YOU HAVE ANY BASIS FOR RECOVERING DAMAGES DESPITE THE PRECEDING DISCLAIMER OF WARRANTY, YOU CAN RECOVER FROM MICROSOFT AND ITS SUPPLIERS ONLY DIRECT DAMAGES UP TO U.S. $5.00. YOU CANNOT RECOVER ANY OTHER DAMAGES, INCLUDING CONSEQUENTIAL, LOST PROFITS, SPECIAL, INDIRECT, OR INCIDENTAL DAMAGES. This limitation applies to (i) anything related to the Software, services, content (including code) on third party Internet sites, or third party applications; and (ii) claims for breach of contract, warranty, guarantee, or condition; strict liability, negligence, or other tort; or any other claim; in each case to the extent permitted by applicable law. It also applies even if Microsoft knew or should have known about the possibility of the damages. The above limitation or exclusion may not apply to you because your state, province, or country may not allow the exclusion or limitation of incidental, consequential, or other damages."; Bold = $false; Indent = $true }
    @{ Text = "8. BINDING ARBITRATION AND CLASS ACTION WAIVER. This section applies if you live in (or, if a business, your principal place of business is in) the United States. If you and Microsoft have a dispute, you and Microsoft agree to try for 60 days to resolve it informally. If you and Microsoft can't, you and Microsoft agree to binding individual arbitration before the American Arbitration Association under the Federal Arbitration Act (`"FAA`"), and not to sue in court in front of a judge or jury. Instead, a neutral arbitrator will decide. Class action lawsuits, class-wide arbitrations, private attorney-general actions, and any other proceeding where someone acts in a representative capacity are not allowed; nor is combining individual proceedings without the consent of all parties. The complete Arbitration Agreement contains more terms and is at https://aka.ms/arb-agreement-4 . You and Microsoft agree to these terms."; Bold = $false; Indent = $true }
    @{ Text = "9. LAW AND VENUE. If U.S. federal jurisdiction exists, you and Microsoft consent to exclusive jurisdiction and venue in the federal court in King County, Washington for all disputes heard in court (excluding arbitration). If not, you and Microsoft consent to exclusive jurisdiction and venue in the Superior Court of King County, Washington for all disputes heard in court (excluding arbitration)."; Bold = $false; Indent = $true }
    @{ Text = "10. ENTIRE AGREEMENT. This agreement, and any other terms Microsoft may provide for supplements, updates, or third-party applications, is the entire agreement for the software."; Bold = $false; Indent = $true }
)

[xml]$eulaXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="ADFS Diagnostic Tools - License Agreement"
        Height="800" Width="860" 
        WindowStartupLocation="CenterScreen"
        ResizeMode="NoResize"
        Background="#F3F3F3">
    <Window.Resources>
        <SolidColorBrush x:Key="AccentBrush" Color="#0078D4"/>
        <SolidColorBrush x:Key="AccentHoverBrush" Color="#106EBE"/>
        <SolidColorBrush x:Key="AccentPressedBrush" Color="#005A9E"/>
        <SolidColorBrush x:Key="CardBrush" Color="#FFFFFF"/>
        <SolidColorBrush x:Key="BorderBrush" Color="#E1E1E1"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1A1A1A"/>
        <FontFamily x:Key="AppFont">Segoe UI</FontFamily>

        <Style x:Key="PrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource AccentBrush}"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}" BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentHoverBrush}"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentPressedBrush}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="SecondaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{StaticResource AppFont}"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                BorderBrush="{TemplateBinding BorderBrush}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#E8E8E8"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#D0D0D0"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="16">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <StackPanel Grid.Row="0" Margin="0,0,0,8">
            <TextBlock Text="License Agreement" FontSize="20" FontWeight="Bold"
                       FontFamily="{StaticResource AppFont}" Foreground="{StaticResource AccentBrush}"/>
            <Rectangle Height="2" Fill="{StaticResource AccentBrush}" Margin="0,6,0,0"
                       HorizontalAlignment="Left" Width="50" RadiusX="1" RadiusY="1"/>
            <TextBlock Text="Please read the following license agreement carefully before continuing."
                       FontSize="13" FontFamily="{StaticResource AppFont}" Foreground="{StaticResource TextPrimary}"
                       Margin="0,8,0,0"/>
        </StackPanel>

        <Border Grid.Row="1" Background="White" CornerRadius="6"
                BorderBrush="{StaticResource BorderBrush}" BorderThickness="1" Margin="0,4,0,0">
            <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="12,8">
                <StackPanel x:Name="EulaPanel" Grid.IsSharedSizeScope="True"
                            TextBlock.FontSize="13" TextBlock.FontFamily="{StaticResource AppFont}"
                            TextBlock.Foreground="{StaticResource TextPrimary}" TextBlock.LineHeight="20"/>
            </ScrollViewer>
        </Border>

        <StackPanel Grid.Row="2" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
            <Button x:Name="AcceptBtn" Content="Accept" Style="{StaticResource PrimaryButton}" Margin="0,0,10,0"/>
            <Button x:Name="DeclineBtn" Content="Decline" Style="{StaticResource SecondaryButton}"/>
        </StackPanel>
    </Grid>
</Window>
"@

    $reader = New-Object System.Xml.XmlNodeReader $eulaXaml
    $eulaWindow = [Windows.Markup.XamlReader]::Load($reader)

    $eulaPanel  = $eulaWindow.FindName("EulaPanel")
    $acceptBtn  = $eulaWindow.FindName("AcceptBtn")
    $declineBtn = $eulaWindow.FindName("DeclineBtn")

    New-TextBlockPanel -Panel $eulaPanel -Parts $eulaParts

    $acceptBtn.Add_Click({
        $eulaWindow.Tag = "Accept"
        $eulaWindow.Close()
    })

    $declineBtn.Add_Click({
        $eulaWindow.Tag = "Decline"
        $eulaWindow.Close()
    })

    $null = $eulaWindow.ShowDialog()
    return $eulaWindow.Tag
}
#endregion EULA

Function Show-RunDialog {

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="ADFS Trace Collector"
        Width="860" Height="680"
        WindowStartupLocation="CenterScreen"
        ResizeMode="NoResize"
        Background="#F3F3F3">

    <Window.Resources>
        <!-- Accent color -->
        <SolidColorBrush x:Key="AccentBrush" Color="#0078D4"/>
        <SolidColorBrush x:Key="AccentHoverBrush" Color="#106EBE"/>
        <SolidColorBrush x:Key="AccentPressedBrush" Color="#005A9E"/>
        <SolidColorBrush x:Key="CardBrush" Color="#ffffff"/>
        <SolidColorBrush x:Key="BorderBrush" Color="#E1E1E1"/>
        <SolidColorBrush x:Key="SubtleBrush" Color="#f9f9f9"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1A1A1A"/>
        <SolidColorBrush x:Key="TextSecondary" Color="#616161"/>
        <SolidColorBrush x:Key="DisabledText" Color="#A0A0A0"/>

        <!-- App Font -->
        <FontFamily x:Key="AppFont">Segoe UI</FontFamily>

        <!-- Modern GroupBox Style -->
        <Style x:Key="ModernGroupBox" TargetType="GroupBox">
            <Setter Property="Margin" Value="0,4,0,0"/>
            <Setter Property="Padding" Value="10,4,10,6"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="GroupBox">
                        <Grid>
                            <Grid.RowDefinitions>
                                <RowDefinition Height="Auto"/>
                                <RowDefinition Height="*"/>
                            </Grid.RowDefinitions>
                            <Border Grid.Row="0" Background="{StaticResource SubtleBrush}"
                                    BorderBrush="{StaticResource BorderBrush}" BorderThickness="1,1,1,0"
                                    CornerRadius="6,6,0,0" Padding="12,5">
                                <ContentPresenter ContentSource="Header"
                                    TextBlock.FontWeight="SemiBold" TextBlock.FontSize="13"
                                    TextBlock.Foreground="{StaticResource TextPrimary}"/>
                            </Border>
                            <Border Grid.Row="1" Background="{StaticResource CardBrush}"
                                    BorderBrush="{StaticResource BorderBrush}" BorderThickness="1,0,1,1"
                                    CornerRadius="0,0,6,6" Padding="{TemplateBinding Padding}">
                                <ContentPresenter/>
                            </Border>
                        </Grid>
                    </ControlTemplate>
                </Setter.Value>
                </Setter>
        </Style>

        <!-- Modern CheckBox Style -->
        <Style TargetType="CheckBox">
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{DynamicResource AppFont}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="Margin" Value="0,4,20,4"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Style.Triggers>
                <Trigger Property="IsEnabled" Value="False">
                    <Setter Property="Foreground" Value="{StaticResource DisabledText}"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <!-- Primary Button Style (OK) -->
        <Style x:Key="PrimaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource AccentBrush}"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{DynamicResource AppFont}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="0">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentHoverBrush}"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="{StaticResource AccentPressedBrush}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="border" Property="Background" Value="#CCE4F7"/>
                                <Setter Property="Foreground" Value="#99BFDF"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Secondary Button Style (Cancel / Browse) -->
        <Style x:Key="SecondaryButton" TargetType="Button">
            <Setter Property="Background" Value="{StaticResource CardBrush}"/>
            <Setter Property="Foreground" Value="{StaticResource TextPrimary}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{DynamicResource AppFont}"/>
            <Setter Property="Padding" Value="24,5"/>
            <Setter Property="MinWidth" Value="100"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                CornerRadius="4" Padding="{TemplateBinding Padding}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                BorderBrush="{TemplateBinding BorderBrush}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#E8E8E8"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="border" Property="Background" Value="#D0D0D0"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Modern TextBox Style -->
        <Style TargetType="TextBox">
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="FontFamily" Value="{DynamicResource AppFont}"/>
            <Setter Property="Padding" Value="10,5"/>
            <Setter Property="BorderBrush" Value="{StaticResource BorderBrush}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Background" Value="White"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="TextBox">
                        <Border x:Name="border" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="4">
                            <ScrollViewer x:Name="PART_ContentHost" Margin="0"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="border" Property="BorderBrush" Value="#ABABAB"/>
                            </Trigger>
                            <Trigger Property="IsFocused" Value="True">
                                <Setter TargetName="border" Property="BorderBrush" Value="{StaticResource AccentBrush}"/>
                                <Setter TargetName="border" Property="BorderThickness" Value="2"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
    </Window.Resources>

    <Grid Margin="16">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Title Bar -->
        <Grid Grid.Row="0" Margin="0,0,0,8">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0">
                <TextBlock FontWeight="Bold" FontFamily="{StaticResource AppFont}" Foreground="{StaticResource AccentBrush}">
                    <Run Text="ADFS Trace Collector" FontSize="20"/>
                    <Run Text=" $scriptversion" FontSize="13"/>
                </TextBlock>
                <Rectangle Height="2" Fill="{StaticResource AccentBrush}" Margin="0,6,0,0"
                           HorizontalAlignment="Left" Width="50" RadiusX="1" RadiusY="1"/>
            </StackPanel>
            <ComboBox x:Name="LangCombo" Grid.Column="1" VerticalAlignment="Top" Margin="0,4,0,0"
                      Width="120" FontSize="12" FontFamily="{DynamicResource AppFont}"
                      SelectedIndex="0" IsEditable="False"/>
        </Grid>

        <!-- Description Area -->
        <Border Grid.Row="1" Background="White" CornerRadius="6"
                BorderBrush="{StaticResource BorderBrush}" BorderThickness="1"
                Margin="0,0,0,4">
            <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="16,12">
                <StackPanel x:Name="DescriptionPanel" Grid.IsSharedSizeScope="True"
                            TextBlock.FontSize="13" TextBlock.FontFamily="{DynamicResource AppFont}"
                            TextBlock.Foreground="{StaticResource TextPrimary}" TextBlock.LineHeight="20"/>
            </ScrollViewer>
        </Border>

        <!-- Scenario Group -->
        <GroupBox Grid.Row="2" Header="Scenario" Style="{StaticResource ModernGroupBox}">
            <Canvas Height="22" Margin="0,2,0,0">
                <CheckBox x:Name="cfgonly" Content="Configuration only" Canvas.Left="0" Canvas.Top="2"/>
                <CheckBox x:Name="TracingMode" Content="Runtime Tracing" Canvas.Left="220" Canvas.Top="2"/>
            </Canvas>
        </GroupBox>

        <!-- Options Row -->
        <Grid Grid.Row="3" Margin="0,4,0,0">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>

            <GroupBox Grid.Column="0" Header="Options" Style="{StaticResource ModernGroupBox}"
                      Margin="0,0,8,0">
                <Canvas Height="22" Margin="0,2,0,0">
                    <CheckBox x:Name="NetTrace" Content="Include Network Traces" IsEnabled="False" Canvas.Left="0" Canvas.Top="2"/>
                    <CheckBox x:Name="perfc" Content="Include Performance Counter" IsEnabled="False" Canvas.Left="220" Canvas.Top="2"/>
                </Canvas>
            </GroupBox>

            <GroupBox Grid.Column="1" x:Name="AdvancedGroup" Style="{StaticResource ModernGroupBox}"
                      MinWidth="260" Margin="0">
                <WrapPanel Orientation="Horizontal" Margin="0,2,0,0">
                    <CheckBox x:Name="advancedCheck" IsEnabled="False"/>
                </WrapPanel>
            </GroupBox>
        </Grid>

        <!-- Destination Folder -->
        <GroupBox Grid.Row="4" Style="{StaticResource ModernGroupBox}"
                  Header="Destination Folder">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBox x:Name="TargetFolder" Grid.Column="0" Margin="0,4,8,0"
                         VerticalContentAlignment="Center"/>
                <Button x:Name="SelFolder" Grid.Column="1" Content="Browse..."
                        Style="{StaticResource SecondaryButton}" Margin="0,4,0,0"
                        MinWidth="90" Padding="16,5"/>
            </Grid>
        </GroupBox>

        <!-- Action Buttons -->
        <StackPanel Grid.Row="5" Orientation="Horizontal" HorizontalAlignment="Right"
                    Margin="0,12,0,0">
            <Button x:Name="Okbtn" Content="OK" Style="{StaticResource PrimaryButton}"
                    IsEnabled="False" Margin="0,0,10,0"/>
            <Button x:Name="cnlbtn" Content="Cancel" Style="{StaticResource SecondaryButton}"/>
        </StackPanel>
    </Grid>
</Window>
"@

# Parse XAML
$reader = New-Object System.Xml.XmlNodeReader $xaml
$Window = [Windows.Markup.XamlReader]::Load($reader)

# Get named controls
$DescriptionPanel = $Window.FindName("DescriptionPanel")
$cfgonly           = $Window.FindName("cfgonly")
$TracingMode       = $Window.FindName("TracingMode")
$NetTrace          = $Window.FindName("NetTrace")
$perfc             = $Window.FindName("perfc")
$AdvancedGroup     = $Window.FindName("AdvancedGroup")
$advancedCheck     = $Window.FindName("advancedCheck")
$TargetFolder      = $Window.FindName("TargetFolder")
$SelFolder         = $Window.FindName("SelFolder")
$Okbtn             = $Window.FindName("Okbtn")
$cnlbtn            = $Window.FindName("cnlbtn")

# Helper: build GroupBox header with optional warning icon + tooltip
function Set-AdvancedGroupHeader {
    param([string]$HeaderText, [string]$WarningText)
    if ($WarningText) {
        $sp = New-Object System.Windows.Controls.StackPanel
        $sp.Orientation = 'Horizontal'
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = $HeaderText
        $tb.VerticalAlignment = 'Center'
        [void]$sp.Children.Add($tb)
        $icon = New-Object System.Windows.Controls.TextBlock
        $icon.Text = " $([char]0x26A0)"
        $icon.FontFamily = [System.Windows.Media.FontFamily]::new('Segoe UI Symbol')
        $icon.Foreground = [System.Windows.Media.Brushes]::DarkOrange
        $icon.FontSize = 14
        $icon.VerticalAlignment = 'Center'
        $icon.Cursor = [System.Windows.Input.Cursors]::Help
        $icon.ToolTip = $WarningText
        [void]$sp.Children.Add($icon)
        $AdvancedGroup.Header = $sp
    } else {
        $AdvancedGroup.Header = $HeaderText
    }
}

# Language dropdown
$LangCombo = $Window.FindName("LangCombo")
$langMap = [ordered]@{
    'English'            = 'EN'
    '日本語'             = 'JP'
    'Español'            = 'ES'
    'Français'           = 'FR'
    '繁體中文'           = 'ZH'
    '简体中文'           = 'ZHS'
    'العربية'            = 'AR'
}
foreach ($display in $langMap.Keys) {
    [void]$LangCombo.Items.Add($display)
}
$LangCombo.SelectedIndex = 0

$uiStrings = Get-UILocalizedStrings $isproxy

# Lookup GroupBox parents for header updates
$scenarioGroup  = $cfgonly.Parent.Parent        # GroupBox containing Scenario
$optionsGroup   = $NetTrace.Parent.Parent        # GroupBox containing Options
$destGroup      = $TargetFolder.Parent.Parent    # GroupBox containing Destination Folder

# Language switch function
$script:currentLang = 'EN'
$setLanguage = {
    param([string]$lang)
    $s = $uiStrings[$lang]
    $script:currentLang = $lang

    # Window title
    $Window.Title = $s.WindowTitle

    # GroupBox headers
    $scenarioGroup.Header  = $s.ScenarioHeader
    $optionsGroup.Header   = $s.OptionsHeader
    Set-AdvancedGroupHeader -HeaderText $s.AdvancedHeader -WarningText $s.AdvancedWarning
    $destGroup.Header      = $s.DestFolder

    # CheckBox labels
    $cfgonly.Content       = $s.ConfigOnly
    $TracingMode.Content   = $s.RuntimeTracing
    $NetTrace.Content      = $s.NetTraceLabel
    $perfc.Content         = $s.PerfLabel
    $advancedCheck.Content = $s.AdvancedLabel

    # Buttons
    $SelFolder.Content     = $s.BrowseBtn
    $Okbtn.Content         = $s.OkBtn
    $cnlbtn.Content        = $s.CancelBtn

    # Description panel
    New-TextBlockPanel -Panel $DescriptionPanel -Parts $s.DescriptionParts

    # Font family for CJK languages
    $fontFamily = switch ($lang) {
        'ZHS' { 'Microsoft YaHei, Segoe UI' }
        'ZH'  { 'Microsoft JhengHei, Segoe UI' }
        'JP'  { 'Yu Gothic UI, Meiryo, Segoe UI' }
        'AR'  { 'Sakkal Majalla, Segoe UI' }
        default { 'Segoe UI' }
    }
    $Window.Resources['AppFont'] = [System.Windows.Media.FontFamily]::new($fontFamily)
    $Window.FontFamily = [System.Windows.Media.FontFamily]::new($fontFamily)

    # RTL support for Arabic
    $flowDir = if ($lang -eq 'AR') { [System.Windows.FlowDirection]::RightToLeft } else { [System.Windows.FlowDirection]::LeftToRight }
    $Window.FlowDirection = $flowDir

    # Sync combo selection (avoid re-triggering)
    $displayName = ($langMap.GetEnumerator() | Where-Object { $_.Value -eq $lang }).Key
    if ($LangCombo.SelectedItem -ne $displayName) {
        $LangCombo.SelectedItem = $displayName
    }
}

# Wire language dropdown
$LangCombo.Add_SelectionChanged({
    $selected = $LangCombo.SelectedItem
    if ($selected -and $langMap.Contains($selected)) {
        & $setLanguage $langMap[$selected]
    }
})

# Apply default language
& $setLanguage 'EN'

# ---- Event Handlers ----

# OK is only enabled when a scenario is selected AND a valid destination path is entered
$updateOkState = {
    $scenarioSelected = [bool]$cfgonly.IsChecked -or [bool]$TracingMode.IsChecked
    $pathValid = -not [string]::IsNullOrWhiteSpace($TargetFolder.Text) -and (Test-PathFormat $TargetFolder.Text)
    $Okbtn.IsEnabled = $scenarioSelected -and $pathValid
}

# "Configuration only" checked/unchecked
$cfgonly.Add_Checked({
    $TracingMode.IsEnabled  = $false
    $NetTrace.IsEnabled     = $false
    $perfc.IsEnabled        = $false
    $advancedCheck.IsEnabled = $false
    & $updateOkState
})
$cfgonly.Add_Unchecked({
    $TracingMode.IsEnabled = $true
    $NetTrace.IsEnabled    = $false
    & $updateOkState
})

# "Runtime Tracing" checked/unchecked
$TracingMode.Add_Checked({
    $cfgonly.IsEnabled       = $false
    $NetTrace.IsEnabled      = $true
    $NetTrace.IsChecked      = $true
    $perfc.IsEnabled         = $true
    $advancedCheck.IsEnabled = $true
    & $updateOkState
})
$TracingMode.Add_Unchecked({
    $cfgonly.IsEnabled       = $true
    $NetTrace.IsChecked      = $false
    $NetTrace.IsEnabled      = $false
    $perfc.IsChecked         = $false
    $perfc.IsEnabled         = $false
    $advancedCheck.IsChecked = $false
    $advancedCheck.IsEnabled = $false
    & $updateOkState
})

# Browse button (WPF folder browser — works on Server Core)
$SelFolder.Add_Click({
    $s = $uiStrings[$script:currentLang]
    $selected = Show-FolderBrowserDialog -InitialPath $TargetFolder.Text `
        -DialogTitle $s.FBTitle -Prompt $s.FBPrompt `
        -OkLabel $s.FBOk -CancelLabel $s.FBCancel `
        -NewFolderLabel $s.FBNewFolder
    if ($selected) {
        $TargetFolder.Text = $selected
    }
})

# Validate path on text change
$TargetFolder.Add_TextChanged({
    & $updateOkState
})

# OK button
$Okbtn.Add_Click({
    $Window.Tag = "OK"
    $Window.Close()
})

# Cancel button
$cnlbtn.Add_Click({
    $Window.Tag = "Cancel"
    $Window.Close()
})

# Show the window
$null = $Window.ShowDialog()

if ($Window.Tag -eq "OK") {
    return New-Object psobject -Property @{
        Path             = $TargetFolder.Text
        TraceEnabled     = $TracingMode.IsChecked
        NetTraceEnabled  = $NetTrace.IsChecked
        ConfigOnly       = $cfgonly.IsChecked
        PerfCounter      = $perfc.IsChecked
        LdapTraceEnabled = if (!$isproxy) { $advancedCheck.IsChecked } else { $false }
        WAPTraceEnabled  = if ($isproxy)  { $advancedCheck.IsChecked } else { $false }
    }
}
else {
    Exit-Script -Message "Script was canceled by User" -Code 0
}
}

Function Exit-Script {
    # Shows the message(s) and waits for a key before exiting, so the text stays readable when the
    # script was started with "Run with PowerShell" (the window closes on exit). No console (redirected input) --> no wait.
    param([string[]]$Message, [int]$Code = 1)
    foreach ($m in $Message) { Write-Host $m -ForegroundColor Red }
    Write-Host "Press any key to exit." -ForegroundColor Yellow
    try { [void][Console]::ReadKey($true) } catch { }
    exit $Code
}

Function Wait-UserKeyPress { param([String]$Message)
    # Waits for CTRL+Y in the console (PowerShell ISE is blocked at script start)
    Write-Host -NoNewline $Message -ForegroundColor Yellow
    do {$keyInfo = [Console]::ReadKey($false)} until ($keyInfo.Key -eq 'Y' -and $keyInfo.Modifiers -eq 'Control')
}
#endregion
##########################################################################
#region Functions
Function Get-RegistryValue {
    # Reads one registry value with the .NET registry API. Missing key or value --> $null (no error).
    param(
        [Microsoft.Win32.RegistryKey]$Hive = [Microsoft.Win32.Registry]::LocalMachine,
        [string]$SubKey,
        [string]$Name
    )
    $key = $Hive.OpenSubKey($SubKey)
    if ($null -eq $key) { return $null }
    try { return $key.GetValue($Name) } finally { $key.Dispose() }
}

Function Test-IsAdmin {
    return ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Function Test-IsServerOS {
    $productType = Get-RegistryValue -SubKey 'SYSTEM\CurrentControlSet\Control\ProductOptions' -Name 'ProductType'
    #return value can be "WinNT" for client OS, "ServerNT" for server OS and "LanmanNT" for domain controllers. We consider both ServerNT and LanmanNT as Server OS
    return $productType -ne 'WinNT'
}

function Test-IsWAPInstalled {
    #always ensure we return a result
    $result = $false
    $result = ((Get-WindowsFeature -name ADFS-Proxy).Installed -or (Get-WindowsFeature -name Web-Application-Proxy).Installed)
    return $result
}

function Test-IsADFSInstalled {
    #role installed (not necessarily configured)
    return [bool](Get-WindowsFeature -Name ADFS-Federation).Installed
}

function Invoke-LdapQuery {
  param(
	[string]$filter,
	[string[]]$att,
    [string]$conn,
    [string]$basedn
  )
    # Returns a SearchResponse on success, otherwise the exception object (never $null),
    # so callers can always test $re.GetType().Name -eq 'SearchResponse'.

    $c = $null
    try {
        $c = New-Object System.DirectoryServices.Protocols.LdapConnection ($conn)
        $c.SessionOptions.SecureSocketLayer = $false
        $c.SessionOptions.Sealing = $true
        $c.SessionOptions.Signing = $true
        $c.AuthType = [System.DirectoryServices.Protocols.AuthType]::Kerberos
        #rather timeout than waiting for too long... (set before Bind so it also applies to the bind)
        $c.Timeout = [timespan]::FromSeconds(45)
        $c.Bind()

        if ([string]::IsNullOrEmpty($basedn)) {
            $basedn = (New-Object System.DirectoryServices.DirectoryEntry("LDAP://$conn/RootDSE")).DefaultNamingContext
        }

        $scope = [System.DirectoryServices.Protocols.SearchScope]::Subtree
        $r = New-Object System.DirectoryServices.Protocols.SearchRequest -ArgumentList $basedn,$filter,$scope,$att
        return $c.SendRequest($r)
    }
    catch {
        # .NET method errors arrive wrapped (MethodInvocationException); return the real LDAP exception if there is one
        if ($null -ne $_.Exception.InnerException) { return $_.Exception.InnerException }
        return $_.Exception
    }
    finally {
        if ($null -ne $c) { $c.Dispose() }
    }
}

function Get-CertificatesFromStore {
    param(
      [string]$StoreName
    )
  
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName,[System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    $certcollection = $store.Certificates 
    $store.Close()
    
    return $certcollection
}

function Get-CertificateKeyInfo {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    # CAPI (CSP) key: CspKeyContainerInfo via the legacy PrivateKey property
    $csp = $null
    try { $csp = $Certificate.PrivateKey.CspKeyContainerInfo } catch { }
    if ($null -ne $csp) {
        return [PSCustomObject]@{
            Exportable   = $csp.Exportable
            ProviderName = $csp.ProviderName
            Keyspec      = switch ($csp.KeyNumber) { 'Exchange' { 'AT_EXCHANGE' } 'Signature' { 'AT_SIGNATURE' } default { [string]$csp.KeyNumber } }
        }
    }

    # CNG (KSP) key: RSA or ECDsa key object exposing the CngKey
    $key = $null
    try {
        $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -eq $key) { $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
        if ($null -ne $key -and $key.Key -is [System.Security.Cryptography.CngKey]) {
            $exportFlags = [System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
            return [PSCustomObject]@{
                Exportable   = [bool]($key.Key.ExportPolicy -band $exportFlags)
                ProviderName = $key.Key.Provider.Provider
                Keyspec      = 'CNG'
            }
        }
    }
    catch {
        return [PSCustomObject]@{ Exportable = $null; ProviderName = "unknown (key not accessible: $($_.Exception.Message))"; Keyspec = 'CNG' }
    }
    finally {
        if ($null -ne $key) { $key.Dispose() }
    }

    return [PSCustomObject]@{ Exportable = $null; ProviderName = 'unknown'; Keyspec = 'unknown' }
}

function Get-ThumbprintSet([string]$subKeyPath) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKeyPath)
    if ($null -ne $key) {
        try { foreach ($n in $key.GetSubKeyNames()) { [void]$set.Add($n) } } finally { $key.Close() }
    }
    return ,$set
}

function Get-CertificateReport {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateSet("My", "Root", "CA", "NtAuth", "ADFSTrustedDevices", "ClientAuthIssuer")]
        [string]$StoreName
    )

    $storePath = switch ($StoreName) {
        "My"   { [System.Security.Cryptography.X509Certificates.StoreName]::My }
        "Root" { [System.Security.Cryptography.X509Certificates.StoreName]::Root }
        default { $StoreName }
    }

    # read once per store: which thumbprints come from AD (EnterpriseCertificates) or GPO (Policies)
    if ($StoreName -in 'Root','CA') {
        $dsSet  = Get-ThumbprintSet "SOFTWARE\Microsoft\EnterpriseCertificates\$StoreName\Certificates"
        $gpoSet = Get-ThumbprintSet "SOFTWARE\Policies\Microsoft\SystemCertificates\$StoreName\Certificates"
    }

    $report = New-Object System.Collections.Generic.List[object]

    foreach ($cert in (Get-CertificatesFromStore $storePath)) {
        $props = [ordered]@{ Issuer = $cert.Issuer }
        if ($cert.FriendlyName) { $props.FriendlyName = $cert.FriendlyName }
        $props.Subject      = $cert.Subject
        $props.NotAfter     = $cert.NotAfter
        $props.NotBefore    = $cert.NotBefore
        $props.SerialNumber = $cert.SerialNumber
        $props.ThumbPrint   = $cert.Thumbprint

        if ($StoreName -eq "My") {
            $props.PrivateKey = $cert.HasPrivateKey
            if ($cert.HasPrivateKey) {
                $keyInfo = Get-CertificateKeyInfo $cert
                $props.Exportable   = $keyInfo.Exportable
                $props.ProviderName = $keyInfo.ProviderName
                $props.Keyspec      = $keyInfo.Keyspec
            } else {
                $props.Exportable   = $null
                $props.ProviderName = $null
                $props.Keyspec      = 'n/a (no private key)'
            }
        }
        else {
            $props.IsRoot = if ($cert.Subject -ne $cert.Issuer) { 'Non-Root' } else { 'Root' }
            $props.Origin = switch ($StoreName) {
                "NtAuth"             { 'DirectoryService' }
                "ADFSTrustedDevices" { 'ADFS' }
                "ClientAuthIssuer"   { 'Registry' }
                default {
                    if ($gpoSet.Contains($cert.Thumbprint))    { 'GroupPolicy' }
                    elseif ($dsSet.Contains($cert.Thumbprint)) { 'DirectoryService' }
                    else                                       { 'Registry' }
                }
            }
        }

        $report.Add([PSCustomObject]$props)
    }

    if ($StoreName -eq "ClientAuthIssuer" -and $report.Count -eq 0) {
        return "WARNING: ClientAuthIssuers is configured on an ADFS related binding but the Certificate store is empty. This can break Certificate Based authentication for users"
    }
    return $report
}

function Test-IsWID {
    # Try to get the SecurityTokenService object and its configuration DB connection string
    $sts = Get-CimInstance -Namespace root/ADFS -ClassName SecurityTokenService -ErrorAction SilentlyContinue
    $connectionString = $sts.ConfigurationDatabaseConnectionString
    # Determine if it's using WID or SSEE
    $result = $connectionString -match "##wid" -or $connectionString -match "##ssee"
    #if Wid  get the service status and service account name
    if ($result) {
        $svc = new-object System.ServiceProcess.ServiceController('MSSQL$MICROSOFT##WID')
        $widaccount = [ServiceConfigHelper]::GetServiceAccount($svc.Name)
    }

    return [PSCustomObject]@{
        IsWID                                 = $result
        ConfigurationDatabaseConnectionString = $connectionString
        IsWIDStarted                          = $svc.Status
        WIDServiceAccount                     = $widaccount
    }
}

function Get-ADFSDBStateFromWID {

$errtemplate= @"
Error: Failed to query ADFS database information from WID.
Details: {0}
"@

   $dbconfig = Test-IsWID
   $dbstates = @{}
   
   #fail-safe: should never be reached, the caller checks IsWID before calling this function.
   #clean return (not break: outside a loop break would end the whole script before the archive is created)
    if (!$dbconfig.IsWID) {
        return "Information: The AD FS configuration database is not WID (Windows Internal Database). WID database status not collected."
    }

    #Verify Service Account for WIDService 
$svcstatustmpl= @'
================ WID Service - Status =================
  Service Status       : {0}
  WID Service Account  : {1}
'@
    $expectedAccount = 'NT SERVICE\MSSQL$MICROSOFT##WID'
    if (!($dbconfig.WIDServiceAccount.IndexOf('_failed') -eq -1)){
        $serviceacc=[string]::Format("Error: An error occurred whilst querying the ServiceAccountName for the Windows Internal Database service. Error Code: {0}`r`n", $dbconfig.WIDServiceAccount)
    } elseif ([string]::Compare($expectedAccount, $dbconfig.WIDServiceAccount, $true) -eq 0  ) {
        $serviceacc=[string]::Format("{0} - Test passed`r`n", $dbconfig.WIDServiceAccount)
    } else {
        $serviceacc=[string]::Format("{0} - Test failed. Expected Account is: {1}`r`n", $dbconfig.WIDServiceAccount, $expectedAccount)
    }
    
    [string]::Format($svcstatustmpl,
                    $(switch ([int]$dbconfig.IsWIDStarted) {
                        ([int][System.ServiceProcess.ServiceControllerStatus]::Running)        { "Running - Test passed" }
                        ([int][System.ServiceProcess.ServiceControllerStatus]::Stopped)        { "Stopped - Test failed" }
                        ([int][System.ServiceProcess.ServiceControllerStatus]::Paused)         { "Paused - Test failed" }
                        ([int][System.ServiceProcess.ServiceControllerStatus]::StartPending)   { "Start Pending - Test failed" }
                        ([int][System.ServiceProcess.ServiceControllerStatus]::StopPending)    { "Stop Pending - Test failed" }
                        default                                                                { "Unknown Status - Test failed" }
                    }),
                    $serviceacc
                    )

   #check if service is running and if then attempt the query
    if ($dbconfig.IsWIDStarted -eq [System.ServiceProcess.ServiceControllerStatus]::Running ) {

    #query basic DB states also retrieve the owner of the DB.
    #general reference on the properties https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-databases-transact-sql?view=sql-server-ver17
$query=@"
    SELECT
    d.name AS DatabaseName,
    suser_sname(d.owner_sid) AS DatabaseOwner,
    d.state_desc AS DatabaseState,
    d.recovery_model_desc AS RecoveryModel,
    d.is_read_only AS IsReadOnly,
    d.is_broker_enabled AS IsBrokerEnabled,
    d.user_access_desc AS AccessMode
    FROM sys.databases AS d
    WHERE d.name LIKE 'ADFS%'
    ORDER BY d.name;
"@

$dbstatustemplate= @'
============= {0} - Status ============
  Database Access      : {1}
  Database State       : {2}
  Broker enabled       : {3}
  Database Owner       : {4}

'@

    $failed = "Test failed"
    $success= "Test passed"
    $padding=16

        try {
            $connection = new-object system.data.SqlClient.SqlConnection($dbconfig.ConfigurationDatabaseConnectionString);
            $connection.Open()
  
            $sqlcmd = $connection.CreateCommand();
            $sqlcmd.CommandText = $query;
            $result = $sqlcmd.ExecuteReader();
            $table = new-object "System.Data.DataTable"
            $table.Load($result)
    
            foreach ($row in $table.Rows) {
                $dbstates[$row.DatabaseName] = @{
                DatabaseState = $row.DatabaseState
                RecoveryModel = $row.RecoveryModel
                IsReadOnly    = $row.IsReadOnly
                AccessMode    = $row.AccessMode
                BrokerEnabled = $row.IsBrokerEnabled
                DBOwner       = $row.DatabaseOwner
                }
            }
        } catch {
            return [string]::Format($errtemplate, $_.Exception.InnerException)
        } finally {
            # Close and dispose the connection if it exists
            if ($connection.State -eq 'Open') {
                $connection.Close()
            }
            $connection.Dispose()
        }
        } else {
            return $([string]::Format($errtemplate, 'WID (Windows Internal Database) service is not running.'))
        }
    
    #loop through the results and format the output
    foreach ($dbname in $dbstates.keys) {
    #access mode is expected to be MULTI_USER. if SINGLE_USER or RESTRICTED_USER is found we show it as failed
        $accmode= switch ($dbstates[$dbname].AccessMode) { 
                 MULTI_USER      { "$($dbstates[$dbname].AccessMode.PadRight($padding)) - $($success)"} 
                 SINGLE_USER     { "$($dbstates[$dbname].AccessMode.PadRight($padding)) - $($failed)" } 
                 RESTRICTED_USER { "$($dbstates[$dbname].AccessMode.PadRight($padding)) - $($failed)" } 
                 }
    # we expect the DB to be online. if any other value is found we show it as failed test
        $dbstate= switch ($dbstates[$dbname].DatabaseState -eq "Online" ) { 
                 true  {"$($dbstates[$dbname].DatabaseState.PadRight($padding)) - $($success)"} 
                 false {"$($dbstates[$dbname].DatabaseState.PadRight($padding)) - $($failed)" } 
                 }
    #broker is expected to be enabled. Else the service may not reload its config after a change was detected (eg after sync)
        $broker = switch ([bool]$dbstates[$dbname].BrokerEnabled) { 
                 true  {"$($dbstates[$dbname].BrokerEnabled.tostring().PadRight($padding)) - $($success)"} 
                 false {"$($dbstates[$dbname].BrokerEnabled.tostring().PadRight($padding)) - $($failed)"} 
                 }

    #format the output
        [string]::Format($dbstatustemplate,
                        ($dbname.PadRight(19)),
                        $accmode,
                        $dbstate,
                        $broker,
                        $dbstates[$dbname].DBOwner
                        )
    }
}

function Get-ServiceSettingsFromDb {
      param(
    [Parameter(Mandatory=$true)]
    [string]$DBConnectionString
    )
    # Validate input
    if ([string]::IsNullOrEmpty($DBConnectionString)) {
        $errMsg = "Error: Database connection string is null or empty."
        throw [System.ArgumentException]::new($errMsg)
    }
    
    #basic validation of the connection string format
    try {
        # Attempt to parse the connection string
        $dbstring = New-Object System.Data.SqlClient.SqlConnectionStringBuilder $DBConnectionString
    }
    catch {
        $errMsg = "Error: Invalid connection string format"
        throw [System.ArgumentException]::new($errMsg,$($_.Exception))
    }
    #Create SQL Connection
    try {
        $connection = new-object system.data.SqlClient.SqlConnection($dbstring.ConnectionString);
        $connection.Open()

        $query = "SELECT * FROM IdentityServerPolicy.ServiceSettings"  
        $sqlcmd = $connection.CreateCommand();
        $sqlcmd.CommandText = $query;
        $result = $sqlcmd.ExecuteReader();
        $table = new-object "System.Data.DataTable"
        $table.Load($result)
        [XML]$SSD=  $table.ServiceSettingsData
    } catch {
        $errMsg = "Error: Failed to connect to or query from ADFS Configuration database"
        throw [System.Exception]::new($errMsg,$($_.Exception))
        
    } finally {
        if ($connection.State -eq 'Open') {
            $connection.Close()
        }
        $connection.Dispose()
    }

    return $SSD
}

function Test-HTTP2Disablement {
   
    If ($WinVer -ge [Version]"10.0.17763") {

    #$regkey is only used for display in the messages below
    $regkey = "HKLM:SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp\"
    $name = "EnableDefaultHTTP2"
    $regkeyvalue = Get-RegistryValue -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' -Name $name

    switch($regkeyvalue)
     {
      0 {
          $returnmsg = @"
Information:
The registry key '$name' DWORD in '$regkey' is configured with the value '0'.
This is a recommended configuration.
"@
        }
      1 {
          $returnmsg = @"
Error:
The registry key '$name' DWORD in '$regkey' is configured with the value '1'.
Please change the value to '0' and reboot the computer.
If HTTP2 is not properly disabled, unexpected issues may occur when accessing published webapplications.
"@
        }
      Default {
          $returnmsg = @"
Error:
The registry key '$name' in '$regkey' does not exist or is incorrectly configured.
Please add it with a value of '0' and reboot the computer.
If HTTP2 is not properly disabled, unexpected issues may occur when accessing published webapplications.
"@
        }
     }
   }
  else {
    $returnmsg =  @"
Information:
The operating system version is lower than Windows Server 2019 (10.0.17763). The registry key 'EnableDefaultHTTP2' is not applicable and does not need to be configured.
"@
   }
   return ($returnmsg)
}
Function Test-WiaSupportedUserAgents {
    # Unsupported user agents may cause issues with WIA authentication on various platforms if internal. In particular mobile apps using webview controls or devices that dont support wia per se
    # usually this is due to using too generic user agents. Update the list as needed. We will extend this list as needed
    $unsupported=@("Mozilla/5.0","Mozilla/4.0","Chrome","FireFox","Safari","Opera","Vivaldi","Brave","OPR","Edg/*","Edge/*","Edg/","Edge/","Edge/12","Webkit/","=~Windows\s*NT.*Edge")
    $agents = (get-adfsproperties).WiasupportedUseragents
    # configured agents that are on the unsupported list (LINQ Intersect: fast hash lookup, case-sensitive, order of $unsupported).
    # Wrapped in @() so the result is a real array with a reliable .Count (the bare LINQ iterator only worked by accident).
    $commonItems = @([System.Linq.Enumerable]::Intersect(
                       [System.Collections.Generic.List[object]]@($unsupported),
                       [System.Collections.Generic.List[object]]@($agents)
                     ))

    if ($commonItems.Count -gt 0) {
        $sb = New-Object System.Text.StringBuilder
        foreach ($item in $commonItems) {
            [void]$sb.Append("   - ")
            [void]$sb.AppendLine([string]$item)
        }
    
        $msgvalue = [String]::Format(
"Warning: The following WiaSupportedUserAgents are known to cause unexpected signin issues with certain device platforms:`r`n{0}The agent string(s) listed are either too generic, lacking device platforms identifiers
or are generally outdated and no longer applicable",$sb)
    
        $message = New-Object -TypeName PSObject
        $message | Add-Member -NotePropertyName 'WiaUserAgentTestResult' -NotePropertyValue $msgvalue
     } else {
        
        $msgvalue = [String]::Format("Informational: WiasupportedUseragents seems to be configured correctly.
If a misconfiguration exists it is currently not known by this script.")
        $message = New-Object -TypeName PSObject
        $message | Add-Member -NotePropertyName 'WiaUserAgentTestResult' -NotePropertyValue $msgvalue
    }
    
    return $message
}

function Get-AzureMFAConfig {
    $dbconfig = Test-IsWID
    #skip if WID is not started as it would definitely fail the query 
    if ($dbconfig.IsWID -and ($dbconfig.IsWIDStarted -ne [System.ServiceProcess.ServiceControllerStatus]::Running )) { 
        $errMsg = "Error: WID (Windows Internal Database) service is not running."
        throw [System.Exception]::new($errMsg)
    }
    
    try {
        $ssd = Get-ServiceSettingsFromDb -DBConnectionString $dbconfig.ConfigurationDatabaseConnectionString
    } catch {
        $errMsg = "Error: Reading Azure MFA Configuration failed."
        throw [System.Exception]::new($errMsg,$($_.Exception))
    }
    if(!$null -eq $ssd) { #loop through the AuthAdapters and find the config for AzureMFAAdapter; we might expand this for other adapters if necessary
        foreach ($AmD in $ssd.ServiceSettingsData.SecurityTokenService.AuthenticationMethods.AuthenticationMethodDescriptor) { 
            if ($AmD.Identifier -eq "AzureMfaAuthentication" -and (!$AmD.ConfigurationData.IsEmpty)) {
                return [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($AmD.ConfigurationData))
            }
        }
    }
}     

function Get-ADFSAzureMfaAdapterConfig {
#exception format template
$errmsgformatter=@"
Error: An error occurred whilst attempting to read the MFA Adapter Configuration.
{0}
{1}
{2}
"@
    #try to get config and handle the exception if it occurs try to provide as much info as possible and break on error
    Try {
        $MFAraw= Get-AzureMFAConfig       
    } Catch { 
        #cycle through the exception chain to provide as much info as possible
        $errstr= [string]::Format($errmsgformatter,
                         $_.Exception.Message,
                         $_.Exception.InnerException.Message,
                         $_.Exception.InnerException.InnerException
                        )
        Return $errstr.TrimEnd()
    }
    
    #try to process the config if it was retrieved
    if($null -ne $MFAraw) {
        $obj = [PSCustomObject]@{}
        $obj| Add-Member -MemberType NoteProperty -Name 'AdapterConfig' -Value $MFAraw
    
        if(($MFAraw -as [XML]).ChildNodes.ClientId -ne '981f26a1-7f43-403b-a875-f8b09b8cd720') {
            $obj| Add-Member -MemberType NoteProperty -Name 'Error' -Value 'The configured ClientId is incorrect and does not match the Azure AD MFA ClientId required. Re-run the MFA AdapterConfig and update the ClientID'
        }
        
        $mfacert= (get-childitem Cert:\LocalMachine\my | where-object {$_.Subject -contains "CN="+ ($MFAraw -as [XML]).ChildNodes.TenantId +", OU=Microsoft AD FS Azure MFA"})
            
        if(![string]::IsNullOrEmpty($mfacert)) { 
            $obj| Add-Member -MemberType NoteProperty -Name 'Information' -Value 'A suitable Azure MFA Certificate was found in the store. Verify that the certificate referenced below is properly registered in AzureAD'
            $obj| Add-Member -MemberType NoteProperty -Name 'Subject' -Value $mfacert.Subject
            $obj| Add-Member -MemberType NoteProperty -Name 'Thumbprint' -Value $mfacert.Thumbprint
            $obj| Add-Member -MemberType NoteProperty -Name 'NotAfter' -Value $mfacert.NotAfter
            $obj| Add-Member -MemberType NoteProperty -Name 'NotBefore' -Value $mfacert.NotBefore
        }
        else {
            $mfacert= get-childitem Cert:\LocalMachine\my | where-object { $_.Subject -match 'OU=Microsoft AD FS Azure MFA' }
            if($mfacert.count -eq '0') {
                $obj| Add-Member -MemberType NoteProperty -Name 'Critical' -Value 'There are no Azure MFA Certificates existing in the local machines store'
            }

            if($mfacert.count -eq '1') {
                $obj| Add-Member -MemberType NoteProperty -Name 'Warning' -Value 'A Certificate was found in store but it does not match the TenantId in the configuration'
                $obj| Add-Member -MemberType NoteProperty -Name 'Subject' -Value $mfacert.Subject
                $obj| Add-Member -MemberType NoteProperty -Name 'Thumbprint' -Value $mfacert.Thumbprint
            }

            if($mfacert.count -gt '1') {
                $obj| Add-Member -MemberType NoteProperty -Name 'Warning' -Value 'More than one suitable Certificate was found in store but none of them matches the TenantId in the configuration'
            }
        }
        
        $adfsreg = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\ADFS")
        
        if ($null -ne $adfsreg) {
            $MFAREG = @('StsUrl','SasUrl','ResourceUri')
            $foundKeys = @()
            
            foreach ($key in $MFAREG) {
            if ($null -ne $adfsreg.GetValue($key)) {
                $foundKeys += $key
            }
            }
            
            if ($foundKeys.Count -eq 0) { 
                $obj | Add-Member -MemberType NoteProperty -Name 'TenantEnvironment' -Value 'Azure MFA has not been configured for Azure Government and will use the default Public environment.'
            }
            else { 
                $obj | Add-Member -MemberType NoteProperty -Name 'TenantEnvironment' -Value 'Registry Entries for Azure Government have been found. Please review the registry'
            
            foreach ($key in $MFAREG) {
                $value = $adfsreg.GetValue($key)
                $obj | Add-Member -MemberType NoteProperty -Name $key -Value $(if ($null -ne $value) { $value } else { 'Key/Value not found' })
            }
            }
            #never forget to close the registry handle
            $adfsreg.Close()
        }
        else {
            $obj | Add-Member -MemberType NoteProperty -Name 'TenantEnvironment' -Value 'Error: ADFS registry key not found'
        }
    return $obj
    }
    else { return "Information:  AzureMFA is not configured in this ADFS Farm." }
}

function Get-ProxySettings {
    $userProxy   = [WinHttp]::GetIEProxyConfigForCurrentUser()
    $systemProxy = [WinHttp]::GetDefaultProxyConfiguration()

    # empty values are shown explicitly, so "not configured" can't be mistaken for "not collected"
    $show = { param($value) if ([string]::IsNullOrEmpty($value)) { '(not configured)' } else { $value } }

    # access type in the wording of 'netsh winhttp show proxy', raw value in brackets
    $accessType = switch ($systemProxy.AccessType) {
        'NoProxy'        { 'Direct access (no proxy server)' }
        'NamedProxy'     { 'Named proxy server' }
        'AutomaticProxy' { 'Automatic proxy' }
        'DefaultProxy'   { 'Default proxy' }
        default          { 'Unknown' }
    }

    return @"
User proxy (Settings > Proxy / Internet Options)
=============================================================
Account                        : $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
Automatically detect settings  : $($userProxy.AutoDetect)
Setup script (PAC) URL         : $(& $show $userProxy.AutoConfigUrl)
Proxy server                   : $(& $show $userProxy.Proxy)
Bypass list                    : $(& $show $userProxy.ProxyBypass)
Note: these are the settings of the account running this script.
      The AD FS service account can have different user proxy settings.

System proxy (WinHTTP, as shown by 'netsh winhttp show proxy')
=============================================================
Access type                    : $accessType ($($systemProxy.AccessType))
Proxy server                   : $(& $show $systemProxy.Proxy)
Bypass list                    : $(& $show $systemProxy.Bypass)
"@
}

Function Get-EventLogConfig ([string]$LogName) {
    New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $LogName
}

Function Enable-DebugEventLog ($events) {
    if($TraceEnabled) {
        ForEach ($evt in $events) {
            try {
                $TraceLog = Get-EventLogConfig $evt
                # capture the original state before any change (restored by Disable-DebugEventLog)
                $EventLogOriginal[$evt] = @{
                    IsEnabled          = $TraceLog.IsEnabled
                    MaximumSizeInBytes = $TraceLog.MaximumSizeInBytes
                    ProviderLevel      = $TraceLog.ProviderLevel
                }

                if ($TraceLog.LogName -like "*Tracing/Debug*") {
                    # debug channel: restart with verbose level (settings can only be changed while the log is disabled)
                    # deliberately NO size limit: the sampled volume can't be predicted and traces may run for a long time;
                    # the protection is that Disable-DebugEventLog always turns the log off at the end
                    $TraceLog.IsEnabled = $false
                    $TraceLog.SaveChanges()
                    $TraceLog.ProviderLevel = 5
                    $TraceLog.IsEnabled = $true
                    $TraceLog.SaveChanges()
                }
                else {
                    # other logs (CAPI2, WAP Session): during the trace at least 100 MB, whether they were running or not
                    # (the 1 MB default is far too small); larger sizes are kept. All logs are turned off again at the end.
                    $minSize = 104857600
                    if ($TraceLog.MaximumSizeInBytes -lt $minSize -or -not $TraceLog.IsEnabled) {
                        if ($TraceLog.MaximumSizeInBytes -lt $minSize) { $TraceLog.MaximumSizeInBytes = $minSize }
                        $TraceLog.IsEnabled = $true
                        $TraceLog.SaveChanges()
                    }
                }
            }
            catch { Write-Host "Could not configure event log '$evt': $($_.Exception.Message)" -ForegroundColor Yellow }
        }
    }
    else
    { Write-Host "Debug Event Logging skipped due to selected scenario" -ForegroundColor DarkCyan }
}

Function Start-EtwTrace {
    if($TraceEnabled) {
        Push-Location $TraceDir
	        ForEach ($ets in $LogmanOn)
	        {
		    cmd /c $ets |Out-Null
            }
        Pop-Location
    }
    else { Write-Host "ETW Tracing skipped due to selected scenario" -ForegroundColor DarkCyan }
}

Function Enable-NetlogonDebug {
    if($TraceEnabled) {
        $subkey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetlogonParamsKey, $true)
        if ($null -eq $subkey) {
            Write-Host "Netlogon Parameters key not found. Netlogon Debug Logging skipped" -ForegroundColor Yellow
            return
        }
        try {
            # Capture the original state (existence, data, type) right before changing it
            foreach ($name in @($setDBFlag, $setNLMaxLogSize)) {
                if ($subkey.GetValueNames() -icontains $name) {
                    $NetlogonOriginal[$name] = @{
                        Exists = $true
                        Value  = $subkey.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        Kind   = $subkey.GetValueKind($name)
                    }
                } else {
                    $NetlogonOriginal[$name] = @{ Exists = $false }
                }
            }

            Write-host "Enabling Netlogon Debug Logging" -ForegroundColor DarkCyan
            $subkey.SetValue($setDBFlag,$setvalue,$setvaltype)

            Write-host "Increasing Netlogon Debug Size to 100 MB" -ForegroundColor DarkCyan
            $subkey.SetValue($setNLMaxLogSize,$setvalue2,$setvaltype2)
        }
        finally {
            # always close the write handle
            $subkey.Close()
        }
    }
    else { Write-Host "Netlogon Logging skipped due to scenario" -ForegroundColor DarkCyan }
}

Function Stop-EtwTrace {
    if($TraceEnabled) {
        Push-Location $TraceDir
        ForEach ($log in $LogmanOff) {
	       	cmd.exe /c $log |Out-Null
	    }
        Pop-Location
    }
    else { Write-host "ETW Tracing was not enabled" -ForegroundColor DarkCyan }
}

Function Disable-NetlogonDebug {
    if($TraceEnabled) {
        $subkey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($NetlogonParamsKey, $true)
        if ($null -eq $subkey) { return }
        try {
            # Restore the state captured in Enable-NetlogonDebug: original data with its original type,
            # or delete the value if it did not exist before. Values never captured are left untouched.
            foreach ($name in @($setDBFlag, $setNLMaxLogSize)) {
                $org = $NetlogonOriginal[$name]
                if ($null -eq $org) { continue }
                if ($org.Exists) { $subkey.SetValue($name, $org.Value, $org.Kind) }
                else             { $subkey.DeleteValue($name, $false) }
            }
        }
        finally {
            $subkey.Close()
        }
    }
    else { Write-host "Netlogon logging was not enabled" -ForegroundColor DarkCyan }
}

Function Disable-DebugEventLog ($events) {
    if($TraceEnabled) {
        ForEach ($evt in $events) {
            # logs never touched by this run are left alone
            $org = $EventLogOriginal[$evt]
            if ($null -eq $org) { continue }
            # All diagnostic logs (AD FS / DRS Tracing/Debug, CAPI2, WAP Session) are ALWAYS left disabled after a trace run,
            # even if they were enabled before: they should only run while diagnostic tracing is actively performed
            # (Windows default: off; the debug channels' default maximum size is huge and could fill the disk).
            # Size and level are restored to the values captured by Enable-DebugEventLog.
            try {
                $TraceLog = Get-EventLogConfig $evt
                $unchanged = (-not $TraceLog.IsEnabled) -and
                             ($TraceLog.MaximumSizeInBytes -eq $org.MaximumSizeInBytes) -and
                             ($TraceLog.ProviderLevel -eq $org.ProviderLevel)
                if ($unchanged) { continue }

                # 1) disable first: debug/analytic channel settings can only be changed while the log is disabled
                if ($TraceLog.IsEnabled) {
                    $TraceLog.IsEnabled = $false
                    $TraceLog.SaveChanges()
                }
                # 2) original size (and level, if one was set)
                $TraceLog.MaximumSizeInBytes = $org.MaximumSizeInBytes
                if ($null -ne $org.ProviderLevel) { $TraceLog.ProviderLevel = $org.ProviderLevel }
                $TraceLog.SaveChanges()
                # 3) originally no level: try to remove the level again (separate step, a rejection must not stop the restore)
                if ($null -eq $org.ProviderLevel -and $null -ne $TraceLog.ProviderLevel) {
                    try { $TraceLog.ProviderLevel = $null; $TraceLog.SaveChanges() } catch { }
                }
                # the log stays disabled (see above)
            }
            catch { Write-Host "Could not restore event log '$evt': $($_.Exception.Message)" -ForegroundColor Yellow }
        }
    }
    else { Write-host "Debug Tracing Eventlogs were not enabled" -ForegroundColor DarkCyan }
}

Function Export-EventLogs {
Param(
		[parameter(Position=0)]
		$events,
		[parameter(Position=1)]
		$RuntimeInMsec
		)

    Push-Location $TraceDir
        ForEach ($evts in $events) {
        $expfilter= '*' #default filter
        #Sec events can be very large; in tracing mode we only  care about the events whilst the trace ran
        #query filter for export is  timebased and calculated on the time the trace collection started and ended + an offset of 5 minutes
        if ($evts -eq 'Security') {
            if($TraceEnabled)
                {
                #"create export filter with : "+$RuntimeInMsec
                $expfilter= '<QueryList>' + '<Query Id="'+0+'" Path="'+$evts+'"><Select Path="'+$evts+'">'+"*[System[TimeCreated[timediff(@SystemTime) &lt;= $RuntimeInMsec]]]"+'</Select></Query></QueryList>'
                }
            else {#only export the last 60 minutes;
                $expfilter= '<QueryList>' + '<Query Id="'+0+'" Path="'+$evts+'"><Select Path="'+$evts+'">'+"*[System[TimeCreated[timediff(@SystemTime) &lt;= 3600000]]]"+'</Select></Query></QueryList>'
                }
        }
		# Replace slashes in the event filename before building the export paths
		$evtx = [regex]::Replace($evts,"/","-")
		$evttarget = $TraceDir +"\"+ $evtx+".evtx"
		$EventSession = New-Object System.Diagnostics.Eventing.Reader.EventLogSession
        $EventSession.ExportLog($evts,'Logname',$expfilter,$evttarget)
    }
    Pop-Location
}

function Get-WidLogs {
    $widlog="$env:windir\WID\Log"
    $wid = $TraceDir + "\Wid"
    #nothing to collect if the WID log folder does not exist (avoids Get-ChildItem errors and an empty Wid folder)
    if (-not (Test-Path -Path $widlog -PathType Container)) {
        Write-Host "WID log folder '$widlog' not found. Skipping WID log collection." -ForegroundColor DarkCyan
        return
    }
    #for the time being we only want to collect the error logs from wid if the cumulative size is less then 25MB was 10 initially
    #(size limit keeps the data collection small; in rare cases these logs can be 1 GB and more)
    if ([math]::Round(((Get-ChildItem $widlog -Filter *.log)| Measure-Object -Property Length -sum).sum / 1Mb ,1) -le 25) {
    New-Item -ItemType directory -Path $wid -Force | Out-Null
    foreach ($file in (Get-ChildItem -Path $widlog -Filter *.log) ) {
        Copy-Item ($file.fullname) -Destination $wid
        }
    }
}

Function Get-AdditionalDiagnostics {
    Push-Location $TraceDir
    ForEach ($logfile in $Filescollector) {
		# 2>&1: error output goes into the command's file instead of the console
		# (e.g. nltest on a WAP that is not domain joined: "Enumerating domain trusts failed: Status = 1722")
		cmd.exe /c "$logfile 2>&1" | out-null
    }
    Get-ProxySettings | out-file  $env:COMPUTERNAME-ProxySettings.txt
    Get-CertificateReport MY| out-file  $env:COMPUTERNAME-Certificates-My.txt
    Get-CertificateReport Root| out-file  $env:COMPUTERNAME-Certificates-Root.txt
    Get-CertificateReport CA| out-file  $env:COMPUTERNAME-Certificates-CA.txt
    Get-CertificateReport NTAuth| out-file  $env:COMPUTERNAME-Certificates-NTAuth.txt
    Get-CertificateReport ADFSTrustedDevices| out-file  $env:COMPUTERNAME-Certificates-ADFSTrustedDevices.txt
    
    if(!$isproxy) {
        Get-Adfssslcertificate|foreach-object {if($_.CtlStoreName -eq "ClientAuthIssuer" ) {Get-CertificateReport ClientAuthIssuer| out-file $env:COMPUTERNAME-Certificates-CliAuthIssuer.txt }}
    
    if ( (Test-IsWID).IsWID) {
        Get-WidLogs
        Get-ADFSDBStateFromWID | out-file $env:COMPUTERNAME-ADFS-DatabaseStatus.txt 
        }
    }
    else {
        # fails e.g. with a broken proxy trust; the error is already in Get-WebApplicationProxySslCertificate.txt (Get-ADFSConfig)
        $sslBindings = try { Get-WebApplicationProxySslCertificate -ErrorAction Stop } catch { @() }
        $sslBindings | foreach-object { if($_.CtlStoreName -eq "ClientAuthIssuer" ) {Get-CertificateReport ClientAuthIssuer| out-file $env:COMPUTERNAME-Certificates-CliAuthIssuer.txt} }
    }
    
    Get-DnsClientCache |Sort-Object -Property Entry |format-list |Out-File $env:COMPUTERNAME-DNSClient-Cache.txt
    Get-ChildItem env: |Format-Table Key,Value -Wrap |Out-File $env:COMPUTERNAME-environment-variables.txt
    Get-NetTCPConnection|Sort-Object -Property LocalAddress |out-file $env:COMPUTERNAME-NetTCPConnection.txt
    get-service|Sort-Object -Property Status -Descending |Format-Table DisplayName,Status,StartType -autosize | out-file $env:COMPUTERNAME-services-running.txt
    get-process |Sort-Object Id |Format-Table Name,Id, SessionId,WorkingSet -AutoSize |out-file $env:COMPUTERNAME-tasklist.txt
    Get-Content $env:windir\system32\drivers\etc\hosts |out-file $env:COMPUTERNAME-hosts.txt
    ((get-childitem $env:Windir\adfs\* -include *.dll,*.exe).VersionInfo |Sort-Object -Property FileVersion |Format-Table FileName, FileVersion) |out-file $env:COMPUTERNAME-ADFS-fileversions.txt
    Test-NetFxConfig |format-list | out-file $env:COMPUTERNAME-DotNetFramework.txt
    Get-WindowsUpdateHTMLReport | out-file $env:COMPUTERNAME-WindowsPatches.html

    Pop-Location
}

function Get-PerfCounterCommand {

    Param(
        # Both parameters are mandatory; PowerShell enforces presence and the allowed values
        [Parameter(Mandatory)]
        [ValidateSet("ADFSProxy", "ADFSBackend")]
        [string]$Scenario,

        [Parameter(Mandatory)]
        [ValidateSet("Create", "Enable", "Disable", "Delete")]
        [string]$Action
    )

    #Action logic
    switch ($Action) {

        "Create" {  # create the perfcounter collection, we distinguish between WAP and ADFS scenario but always add general counters.
                    $joined=""
                    foreach ($Counter in $perfcnt.Keys) {
                        
                        # add role based counters    
                        if ($perfcnt[$Counter].Type -eq $Scenario) {
                        $format = [string]::Format('"{0}" ',$perfcnt[$Counter].CounterName)
                        $joined +=$format
                        }
                        
                      #add WID counters if WID is used and we are in ADFSBackend scenario
                        if ($perfcnt[$Counter].Type -eq 'WID' -and ( (Test-IsWID).IsWID ) -and ($Scenario -eq 'ADFSBackend')) {
                        $format = [string]::Format('"{0}" ',$perfcnt[$Counter].CounterName)
                        $joined +=$format
                        }

                        ## always add general perf counters
                        if ($perfcnt[$Counter].Type -eq 'General') {
                        $format = [string]::Format('"{0}" ',$perfcnt[$Counter].CounterName)
                        $joined +=$format
                        }
                    }
                    #build the string and return it
                    $result = [String]::Format('Logman.exe create counter {0} -o ".\%COMPUTERNAME%-{0}-perf.blg" -f bincirc -max 512 -v mmddhhmm -c {1} -si 00:00:05',$Scenario,$joined.TrimEnd())
                    return $result
        }
        "Enable" { #Enable the perfcounter collection setting it to running state
            return [string]::Format('Logman.exe start {0}',$Scenario)
        }

        "Disable" { #Disable the perfcounter collection setting it to stopped state
            return [string]::Format('Logman.exe stop {0}',$Scenario)
        }

        "Delete" { #Delete the perfcounter collection
            return [string]::Format('Logman.exe delete {0}',$Scenario)
        }
    }
}

Function Start-PerfCounterTrace {
    if ($TraceEnabled -and $PerfCounter) {
                    
        Write-host "Enabling PerfCounter" -ForegroundColor DarkCyan
        
        if ($isproxy) { $Scenario='ADFSProxy' } else {$Scenario='ADFSBackend' }

            Push-Location $TraceDir
            cmd /c $(Get-PerfCounterCommand $Scenario Create) |Out-Null
            cmd /c $(Get-PerfCounterCommand $Scenario Enable) |Out-Null
		    Pop-Location
    }
    else { Write-Host "Performance Monitoring will not be sampled due to selected scenario" -ForegroundColor DarkCyan }
}

Function Stop-PerfCounterTrace {
    if ($TraceEnabled -and $PerfCounter) { 
        
        Write-Host "Stopping Performance Monitoring" -ForegroundColor DarkCyan
        
        if ($isproxy) { $Scenario='ADFSProxy' } else {$Scenario='ADFSBackend' }
        Push-Location $TraceDir
        cmd /c $(Get-PerfCounterCommand $Scenario Disable) |Out-Null
        cmd /c $(Get-PerfCounterCommand $Scenario Delete) |Out-Null
        Pop-Location
    }
    else { Write-Host "Performance Monitoring was not sampled due to selected scenario" -ForegroundColor DarkCyan }
}

Function Start-NetworkTrace {
    if ($TraceEnabled -and $NetTraceEnabled) {
    Write-host "Starting Network Trace" -ForegroundColor DarkCyan
    Push-Location $TraceDir
    #workaround for trace driver initialization failure on certain intel platforms
    $ns = 'netsh trace start capture=yes report=disabled maxsize=1 tracefile=.\%COMPUTERNAME%-network.etl overwrite=yes'
    cmd /c $ns |Out-Null
    cmd /c $DisableNetworkTracer |Out-Null
    #workaround ends
    cmd /c $EnableNetworkTracer |Out-Null
    Pop-Location
    }
}

Function Stop-NetworkTrace {
    if ($TraceEnabled -and $NetTraceEnabled) {
        Write-host "Stopping Network Trace. It may take some time for the data to be flushed to disk. Please be patient`n" -ForegroundColor Yellow
        cmd /c $DisableNetworkTracer |Out-Null
    }
}

Function Start-LdapTrace {
    if(!$isproxy) {
        if ($TraceEnabled -and $LdapTraceEnabled) {
        Write-host "Starting LDAP Trace" -ForegroundColor DarkCyan
        #enable per process ldap tracing ($LdapTraceProcesses); CreateSubKey also opens an existing key without error
        foreach ($p in $LdapTraceProcesses) {
            [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("$LdapTraceKey\$p").Dispose()
        }

        Push-Location $TraceDir
            ForEach ($log in $ldapetlOn) {
	        cmd.exe /c $log |Out-Null
            }
        Pop-Location
        }
    }
}

Function Stop-LdapTrace {
    if(!$isproxy) {
        if($TraceEnabled -and $LdapTraceEnabled) {
            Write-Host "Stopping LDAP Tracing" -ForegroundColor DarkCyan
            Push-Location $TraceDir

            ForEach ($log in $ldapetlOff) {
	    	cmd.exe /c $log |Out-Null
	    	}
            Pop-Location
            #always remove all per process keys, including leftovers from earlier troubleshooting
            #(DeleteSubKeyTree with $false does not throw if a key is already gone, e.g. after an aborted run)
            foreach ($p in $LdapTraceProcesses) {
                try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree("$LdapTraceKey\$p", $false) }
                catch { Write-Warning "Could not remove HKLM\$LdapTraceKey\$p : $($_.Exception.Message)" }
            }
        }
        else { Write-host "LDAP Tracing was not enabled" -ForegroundColor DarkCyan }
    }
}

Function Start-WapTrace {
    if($isproxy) {
        if ($TraceEnabled -and $WAPTraceEnabled) {
            Write-host "Starting WAP Tracing" -ForegroundColor DarkCyan
            Push-Location $TraceDir
            ForEach ($log in $WAPTraceOn) {
	        cmd.exe /c $log |Out-Null
            }

            Pop-Location
        }
    }
}

Function Stop-WapTrace {
    if($isproxy) {
        if($TraceEnabled -and $WAPTraceEnabled) {
            Write-Host "Stopping WAP Tracing" -ForegroundColor DarkCyan
            Push-Location $TraceDir

            ForEach ($log in $WapTraceOff) {
	    	cmd.exe /c $log |Out-Null
	    	}

            Pop-Location
        }
        else { Write-host "WAP Tracing was not enabled" -ForegroundColor DarkCyan }
    }
}

function  Test-KRBEncTypePolicy {
    # Specify the registry key path and the value name
    $keyPath = "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\"
    $valueName = "SupportedEncryptionTypes"
    #by default all Enctypes are enabled .This may change in future we assume defaults unless a policy is configured
    $EncType = 31

    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($keyPath)

    #if policy key exists try to get the value
    if ($null -ne $key) {
        try {
            if ($key.GetValueNames() -icontains $valueName) {
                try { [int]$EncType = $key.GetValue($valueName) }
                catch { <# value is not a valid number: keep the default #> }
            }
        }
        finally {
            #always close the key handle
            $key.Close()
        }
    }

    #GPO sets the etype bits (0x1-0x10) plus optionally the "Future encryption types" flags (0x7FFFFFE0).
    #Keep only the etype bits known to the EncTypes enum. A mask (not subtraction) also handles manually set
    #values (e.g. extra bits like 0x20 AES256-SK, or negative values); unknown bits would otherwise make the
    #enum print a raw number instead of names.
    $EncType = $EncType -band 0x1F
    # finally convert the value to a meaningful string and return
   return ([KrbEnum]::EnumerateKrb($EncType))
}

Function Test-ADFSComputerNameEqFarmName {
    param(
    [Parameter(Mandatory=$true)]
    [string]$farmName
    )

$errortmpl=@"
Error: The host computer name '{0}' is identical to the configured ADFS Farmname '{1}'.
This configuration is unsupported and is known to cause the following issues:
    - windows integrated authentication will fail since the kerberos SPN cannot be registered on the service account without causing conflicts
    - failure to perform Remote Management (WinRM)
    - cause WID synchronization issues
    - preventing the setup/use of additional farmnodes
"@
    try
    {
        $netprop = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $computerName = [string]::Format("{0}.{1}",$netprop.HostName,$netprop.Domainname)

        if ($computerName -eq $farmName)
        {
            $testResult = [string]::Format($errortmpl,$computerName.ToUpper(),$farmName.ToUpper())
            return $testResult
        }

        $testResult = "Test passed"
        return $testResult
    }
    catch [Exception]
    {
        return  [string]::format("Error: Failed to verify the computer name and ADFS Farmname are not overlapping. Error {0}", $_.Exception.Message)  
    }
}

Function Test-ADFSFarmnameIsNotCNAME {
    param(
    [Parameter(Mandatory=$true)]
    [string]$farmName
    )  
    try {
        $resolutionResult = [System.Net.Dns]::GetHostEntry($farmname)
        $resolvedHostName = $resolutionResult.HostName

        if ($resolvedHostName -ne $farmname) {
                $testResult = [String]::format("Warning: The ADFS Farm Name '{0}' is resolved as host '{1}'. This might break windows integrated authentication scenarios.`n",$farmname,$resolvedHostName)
                return $testResult
        }
      
        $testResult = "Test passed"
        return $testResult
    } catch [System.Net.Sockets.SocketException] {
        return [string]::format("Error: Could not resolve the farm name {0} with exception '{1}'",$farmname, $_.Exception.Message)
    }
}

function Get-ADFSFarmNameFromSSLBinding {
    
    try {
        # Get all SSL certificate bindings first
        $sslCertificates = Get-AdfsSslCertificate
        # Find the first valid hostname
        foreach ($cert in $sslCertificates) {
            if (($cert.PortNumber -eq 443) -and 
                ($cert.AppId -eq '5d89a20c-beab-4389-9447-324788eb944a') -and 
                ($cert.HostName -inotlike 'localhost') -and 
                ($cert.HostName -inotlike 'enterpriseregistration*') -and 
                ($cert.HostName -inotlike 'certauth*')) {
                
                # Return the first valid hostname immediately
                return $cert.HostName
            }
        }
        # If no valid hostname found, return $null
        return $null
    }
    catch {
        Write-Warning "Failed to retrieve ADFS SSL certificate bindings: $($_.Exception.Message)"
        return $null
    }
}

function Resolve-ADFSServiceAccount {
    param([string]$AccountName)

    $result = [PSCustomObject]@{
        Account           = $AccountName
        AccountType       = $null      # Domain | BuiltIn
        Status            = $null
        Error             = $null
        Domain            = $null
        DomainController  = $null
        LdapFilter        = $null
        DistinguishedName = $null
        ObjectClass       = $null
        IsGmsa            = $null
        GmsaAllowedHosts  = $null
        Spns              = $null
        EncTypesRaw       = $null      # msDS-SupportedEncryptionTypes as stored (null = not set)
        EncTypes          = $null      # decoded
    }

    # 1) empty / SCM lookup failure (ServiceConfigHelper returns *_failed strings instead of throwing)
    if ([string]::IsNullOrWhiteSpace($AccountName)) {
        $result.Status = 'Empty'; $result.Error = 'No service account configured.'; return $result
    }
    if ($AccountName -like '*_failed') {
        $result.Status = 'ScmFailed'; $result.Error = "Service account could not be read from the Service Control Manager ($AccountName)."; return $result
    }

    # 2) built-in or local account (same rule as in ADFS-tracing.ps1)
    $prefix = if ($AccountName.Contains('\')) { $AccountName.Split('\')[0] } else { $null }
    if ((-not $AccountName.Contains('@') -and -not $AccountName.Contains('\')) -or
        ($prefix -in @('NT AUTHORITY', 'NT SERVICE', '.', $env:COMPUTERNAME))) {
        $result.AccountType = 'BuiltIn'; $result.Status = 'BuiltIn'
        $result.Error = "Built-in or local account '$AccountName': not an AD account, no AD lookup possible."
        return $result
    }

    # 3) domain account: filter and domain from the name format (same as ADFS-tracing.ps1)
    $result.AccountType = 'Domain'
    if ($AccountName.Contains('@')) {
        $result.LdapFilter = "(userprincipalname=$AccountName)"
        $result.Domain     = $AccountName.Split('@')[1]
    } else {
        $result.LdapFilter = "(samaccountname=$($AccountName.Split('\')[1]))"
        $result.Domain     = $prefix
    }

    # 4) domain controller for that domain
    try {
        $result.DomainController = [string](New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($result.Domain)/RootDSE")).dnshostname
    } catch {
        $result.Status = 'LookupFailed'; $result.Error = "No domain controller found for domain '$($result.Domain)': $($_.Exception.Message)"; return $result
    }
    if ([string]::IsNullOrEmpty($result.DomainController)) {
        $result.Status = 'LookupFailed'; $result.Error = "No domain controller found for domain '$($result.Domain)'."; return $result
    }

    # 5) one LDAP query for the account
    $re = Invoke-LdapQuery -filter $result.LdapFilter -att '*' -conn $result.DomainController
    if ($re.GetType().Name -ne 'SearchResponse') {
        if ($re.Response.ResultCode -eq 'NoSuchObject') { $result.Status = 'NotFound'; $result.Error = "Account not found. LDAP: $($re.Response.ErrorMessage)" }
        else { $result.Status = 'LookupFailed'; $result.Error = "LDAP query failed: $($re.Message)" }
        return $result
    }
    if ($re.Entries.Count -eq 0) { $result.Status = 'NotFound'; $result.Error = "Account '$AccountName' not found in AD (filter $($result.LdapFilter))."; return $result }
    if ($re.Entries.Count -gt 1) {
        $result.Status = 'Ambiguous'
        $result.Error  = "$($re.Entries.Count) objects match filter $($result.LdapFilter): " + (($re.Entries | ForEach-Object { $_.DistinguishedName }) -join '; ')
        return $result
    }

    # 6) read the result
    $entry = $re.Entries[0]
    $result.Status            = 'Found'
    $result.DistinguishedName = $entry.DistinguishedName
    $result.ObjectClass       = @($entry.Attributes['objectclass'].GetValues([string]))
    $result.IsGmsa            = $result.ObjectClass -contains 'msDS-GroupManagedServiceAccount'
    if ($result.IsGmsa -and $entry.Attributes.Contains('msds-groupmsamembership')) {
        $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $sd.SetSecurityDescriptorBinaryForm($entry.Attributes['msds-groupmsamembership'][0])
        $result.GmsaAllowedHosts = $sd.AccessToString
    }
    $result.Spns = if ($entry.Attributes.Contains('serviceprincipalname')) { @($entry.Attributes['serviceprincipalname'].GetValues([string])) } else { @() }
    if ($entry.Attributes.Contains('msds-supportedencryptiontypes')) {
        $result.EncTypesRaw = [int]($entry.Attributes['msds-supportedencryptiontypes'].GetValues([string])[0])
        $result.EncTypes    = [KrbEnum]::EnumerateKrb($result.EncTypesRaw)
    }
    return $result
}

function Get-ServiceAccountDetails {
    #initialize  object to store the result: gsad is the acronym of the function name ( g = get, sa = service account, d = details )
    $gsad = New-Object -TypeName PSObject

    #only execute if we are not on proxy/wap
    if (!$isproxy) {
        #get currently config service account if this fails
        try {
            $svc = new-object System.ServiceProcess.ServiceController('adfssrv')
            $SVCACC = [ServiceConfigHelper]::GetServiceAccount($svc.Name)
        } catch {
            $gsad | Add-Member -MemberType NoteProperty -Name "ADFS Service Account" -Value "Error: Failed to retrieve ADFS Service Account from Service Control Manager. The AD FS Role may not be installed. Skipping Service Account checks."
            return $gsad
        }

        #resolve the account (name format, built-in check, LDAP lookup) in one place
        $sa = Resolve-ADFSServiceAccount -AccountName $SVCACC

        switch ($sa.Status) {
            'Empty' {
                #this would be unexpected as the service account is mandatory for a service to run unless someone deleted the service account from service config/registry
                $gsad | Add-Member -MemberType NoteProperty -Name "ADFS Service Account" -Value "Error: No ADFS Service Account configured. This is unexpected and could mean the service account was removed from the service configuration in Windows(Registry)."
                return $gsad
            }
            'ScmFailed' {
                #ServiceConfigHelper returns OpenSCManager_failed / OpenService_failed / QueryServiceConfig_failed instead of throwing
                $gsad | Add-Member -MemberType NoteProperty -Name "ADFS Service Account" -Value "Error: Failed to retrieve ADFS Service Account from Service Control Manager ($SVCACC). The AD FS Role may not be installed. Skipping Service Account checks."
                return $gsad
            }
        }
        $gsad | Add-Member -MemberType NoteProperty -Name "ADFS Service Account" -Value $SVCACC

        #domain of the account, used for the GC connection of the duplicate SPN check below
        #built-in accounts give no domain --> fall back to the domain of this computer (not the farm name, its DNS namespace can differ)
        $domain = $sa.Domain
        if ([string]::IsNullOrEmpty($domain)) {
            try { $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().Name } catch { $domain = $null }
        }

    if ($sa.Status -eq 'BuiltIn') {
        #Built-in or local accounts (LocalSystem, NT AUTHORITY\..., NT SERVICE\..., .\user, <COMPUTERNAME>\user) are not valid
        #AD FS service accounts; typically the AD FS service has not been configured yet. Only the account specific checks are skipped.
        $gsad | Add-Member -MemberType NoteProperty -Name "Service Account Check" -Value "Error: The ADFS service is configured with the built-in or local account '$SVCACC'. AD FS requires a domain user account or a group Managed Service Account (gMSA). The AD FS role may not be configured yet. Account specific checks are skipped."
        # -3: built-in account, no encryption type setting in AD
        $EncType=-3

    } elseif ($sa.Status -eq 'Found') {
        $gsad | Add-Member -MemberType NoteProperty -Name "IsManagedServiceAccount" -Value $sa.IsGmsa

        if ($sa.IsGmsa -and $null -ne $sa.GmsaAllowedHosts) {
            $gsad | Add-Member -MemberType NoteProperty -Name "GMSA allowed Hosts" -value $sa.GmsaAllowedHosts
        }

        #SPNs come from the same account query; none set --> error message
        if ($sa.Spns.Count -gt 0) {
            $gsad | Add-Member -MemberType NoteProperty -Name "OnAccountRegisteredSPN" -Value $sa.Spns
        } else {
            $gsad | Add-Member -MemberType NoteProperty -Name "OnAccountRegisteredSPN" -Value "Error: No SPNs are configured for this Service Account."
        }

        #kerberos encryption type value of the account; not set --> -1
        $EncType = if ($null -eq $sa.EncTypesRaw) { -1 } else { $sa.EncTypesRaw }

    } else {
        #NotFound / Ambiguous / LookupFailed: account specific checks are skipped
        $gsad | Add-Member -MemberType NoteProperty -Name "ServiceAccount query failed" -value ("$($sa.Status): $($sa.Error)`r`nUse AD tools like 'setspn' or 'dsa.msc' to verify the Account exists in AD.")
        # if we failed to find the account use -2 so we later dont call enum but log appropriate message
        $EncType=-2
    }
    
    #refined the Dupe SPN check to not only rely on get-ADFSProperties alone for building the SPN query...this may not work in all cases
    #we now go by the order: http hostname binding -> ADFS Properties -> lastly directly from database
    $farmname = Get-ADFSFarmNameFromSSLBinding
    
    #hostname may still be empty so we may have failed to find the bindings.
    #let assume ADFS service is running and we can query adfsproperties from powershell
    if ($null -eq $farmname ) {
        try {  
            $farmname = (get-adfsproperties -ErrorAction Stop).hostname
        } catch { }
    }

    # if still no hostname last attempt to get the farmname from DB 
    # this is best effort here and limited to WID. The user may not be a DBA or have access to the SQL server 
    if ($null -eq $farmname ) {
        try {
            $dbconfig = Test-IsWID
            if ($dbconfig.IsWID -and ($dbconfig.IsWIDStarted -ne [System.ServiceProcess.ServiceControllerStatus]::Running )) { 
                $errMsg = "Error: WID (Windows Internal Database) service is not running."
                throw [System.Exception]::new($errMsg)
            }
            if ($null -ne $dbconfig.ConfigurationDatabaseConnectionString) {
            $farmname = (Get-ServiceSettingsFromDb -DBConnectionString $dbconfig.ConfigurationDatabaseConnectionString ).ServiceSettingsData.SecurityTokenService.Host.Name
            }
        } catch {}
    }

    #if we have a hostname lets attempt to perform a check for duplicate SPNs
    #first check create the connection object. Use GlobalCatalog as we may have a dupe in a child domain of the forest
    if (!($null -eq $farmname ) -and $domain) {
        try { $gconn = [string](New-Object System.DirectoryServices.DirectoryEntry("GC://$domain/RootDSE")).dnshostname } catch { $gconn = $null }
        if ([string]::IsNullOrEmpty($gconn)) { $gconn = $null }
        #$filter= [string]::format("(serviceprincipalname=*/{0})", $farmname ) 
        # replace old wildcard query with index optimized SPN query for http/farmname and host/farmname. 
        # old query ran against all DS objects which means a DC spents significant CPU and disk io on running through all objects, using host/, http/ query instead runs against the SPN index and is much faster.
        $filter= [string]::format("(|(servicePrincipalName=http/{0})(servicePrincipalName=host/{0})) ", $farmname ) 
        [string]$att = "*"
    }

    #if we dont have a hostname we cannot create the ldap connection and filter so we dont need to run the query after all
    if ($null -eq $farmname) {
        $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value "Test skipped. Could not retrieve ADFS farmname from configuration. The service may not be running or is not yet configured"
    } elseif (-not $domain) {
        $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value "Test skipped. Could not determine the AD domain of the service account or this computer."
    } elseif ($null -eq $gconn) {
        $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value "Test skipped. No global catalog server found for domain '$domain'."
    }

    if (!($null -eq $gconn)) {
        
        $re= Invoke-LdapQuery -filter $filter -att $att -conn $gconn

        if ($null -eq $re -or $re.GetType().Name -ne 'SearchResponse') {
            $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value "Error: The SPN query against the global catalog failed.`r`nCheck manually with: setspn.exe -f -q */$($farmname)"
        } else {
            $entryCount = [int]$re.Entries.Count

            if ($entryCount -eq 0) {
                #name the configured account, except built-in accounts (unsupported, no valid target for the SPN)
                $spnTarget = if ($sa.Status -ne 'BuiltIn') { "the AD FS service account '$SVCACC'" } else { "the AD FS service account" }
                $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value "Error: No account holds the SPN http/ or host/$farmname. Register it on $spnTarget."
            } elseif ($entryCount -gt 1) {
                $obj= $re.Entries | ForEach-Object { 
                                    [String]::Format("`r`nAccount: {0}`r`nSPNs : {1}`n",
                                                $_.distinguishedName ,  
                                                ($_.Attributes.'serviceprincipalname'.GetValues('string') -join " ; ") )
                                                }
                $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value ("Error: $entryCount accounts hold the SPN http/ or host/$farmname. Only the AD FS service account may hold it.`r`n" + $obj)
            } else {
                $obj= $re.Entries | ForEach-Object { 
                                    [String]::Format("`r`nAccount: {0}`r`nSPNs : {1}`n",
                                                $_.distinguishedName ,  
                                                ($_.Attributes.'serviceprincipalname'.GetValues('string') -join " ; ") )
                                                }
                #exactly one holder: for a found domain account it must be the service account itself
                if ($sa.Status -eq 'Found' -and $re.Entries[0].DistinguishedName -ne $sa.DistinguishedName) {
                    $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value ("Error: The SPN for '$farmname' is registered on another account, not on the AD FS service account '$SVCACC'. Kerberos authentication to AD FS will fail.`r`nMove the SPN to the service account.`r`n" + $obj)
                } else {
                    $gsad | Add-Member -MemberType NoteProperty -Name "SPN Check" -Value ("Success: Exactly one account holds the SPN for '$farmname'.`r`n" + $obj)
                }
            }
        }
    }

    #test for DNS Cname since it can break kerberos auth
    if (!($null -eq $farmname )) {
        $adfscnamecheck = Test-ADFSFarmnameIsNotCNAME -farmName $farmname
        if ($adfscnamecheck -ne "Test passed") { 
            $gsad | Add-Member -MemberType NoteProperty -Name "DNSAliasTestResult" -Value $adfscnamecheck
        } else {
            $gsad | Add-Member -MemberType NoteProperty -Name "DNSAliasTestResult" -Value ( [String]::Format("Success: The ADFS Farmname '{0}' resolves correctly without CNAME indirection.", $farmname) )
        }
    } else {
        $gsad | Add-Member -MemberType NoteProperty -Name "DNSAliasTestResult" -Value "Test skipped. Could not retrieve ADFS farmname from configuration. The service may not be running or is not yet configured"
    }

    #computername must not be identical to farmname else breaks kerberos auth and farm management
    if (!($null -eq $farmname )) {
        $adfseqhostres = Test-ADFSComputerNameEqFarmName -farmName $farmname
        if ($adfseqhostres -ne "Test passed") {
            $gsad | Add-Member -MemberType NoteProperty -Name "Farmname-Computername Check" -Value $adfseqhostres
        } else {
            $gsad | Add-Member -MemberType NoteProperty -Name "Farmname-Computername Check" -Value "Success: ADFS Farmname and Computername are different."
        }
    } else {
        $gsad | Add-Member -MemberType NoteProperty -Name "Farmname-Computername Check" -Value "Test skipped. Could not retrieve ADFS farmname from configuration. The service may not be running or is not yet configured"
    }

    #Finally validate that Kerberos Etype Config is sound and we have a matching config between OS and Service Account
    #some message strings
    # Background: since the 2026 Kerberos hardening (CVE-2026-20833; enforcement from April 2026, final from July 2026)
    # domain controllers use AES only for accounts without msDS-SupportedEncryptionTypes and issue RC4 tickets only
    # when an account is explicitly configured for RC4. The DC side (DefaultDomainSupportedEncTypes etc.) is not queried.
    #ready-to-run command for the admin, only if the account was found (needs the ActiveDirectory module and write permission on the account)
    $fixHint = ""
    if ($sa.Status -eq 'Found') {
        $fixCmd  = "Set-ADObject -Identity '{0}' -Replace @{{'msDS-SupportedEncryptionTypes'=24}}" -f $sa.DistinguishedName.Replace("'", "''")
        $fixHint = "`r`nA domain administrator can apply this with the following command on a domain controller or any server with the RSAT AD PowerShell module installed:`r`n" + $fixCmd
    }
    $AesRecommendation = "Recommendation: set 'msds-supportedencryptiontypes' on the service account to 24 (AES only).`r`nUse 36 (0x24, RC4 with AES session keys) only if RC4 is still required." + $fixHint

    # used when the common encryption types contain no AES (RC4 or weaker will be used); both lists are shown in the lines above
    $RC4NotSetMsg = "Kerberos will use RC4, because the service account and the local policy have no AES type in common. RC4 is insecure and considered deprecated.`r`n" + $AesRecommendation

    # used when the service account is explicitly RC4-only but the local policy does not allow RC4
    $RC4NoPolicysupMsg = "The service account allows only RC4, but the local Kerberos policy does not. Kerberos authentication to AD FS will fail.`r`n" + $AesRecommendation
    
    #get KrbConfig from OS Policy
    $HostKrbCfg = Test-KRBEncTypePolicy 

    #theoretically this cannot be null unless the module failed
    if (!($null -eq $HostKrbCfg)) {
         $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from OS (Policy)" -Value $($HostKrbCfg -join " | ") 
    }

    #check etypes from ServiceAccountQuery: not set or explicitly 0 --> AES (default of DCs with the 2026 Kerberos updates)
    #if we failed to find service account previously..skip etype config evaluation

    switch ($EncType) {
        0  { $SvcKrbCfg = 'AES128_CTS_HMAC_SHA1_96','AES256_CTS_HMAC_SHA1_96'
             $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from ServiceAccount" -Value ("set to 0, which counts as not configured. Domain controllers with the 2026 updates use AES, older or unpatched ones may still use RC4.`r`n" + $AesRecommendation)
           }
        -1 { $SvcKrbCfg = 'AES128_CTS_HMAC_SHA1_96','AES256_CTS_HMAC_SHA1_96'
             $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from ServiceAccount" -Value ("not configured. Domain controllers with the 2026 updates use AES, older or unpatched ones may still use RC4.`r`n" + $AesRecommendation)
           }
        -2 { #we failed to find service account previously..nothing to evaluate here
             $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from ServiceAccount" -Value "Failed to enumerate ServiceAccount"
           }
        -3 { #built-in account..no encryption type setting in AD
             $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from ServiceAccount" -Value "Not applicable. '$SVCACC' is a built-in account and has no encryption type setting in AD."
           }
        default { $SvcKrbCfg = [KrbEnum]::EnumerateKrb($EncType) 
                  $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType from ServiceAccount" -Value $($SvcKrbCfg -join " | ")
                } 
    }

    #encryption types supported by both the OS policy and the service account (plain array, so .Count is reliable)
    $commonItems = @($SvcKrbCfg | Where-Object { $HostKrbCfg -contains $_ })

    #built-in account: nothing to compare with the OS policy
    if ($EncType -eq -3) {
        $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "Not evaluated. A comparison with the OS policy needs a domain account or gMSA."

    #service account (or OS policy) could not be evaluated earlier (notFound/NotExisting)
    } elseif ($null -eq $SvcKrbCfg -or $null -eq $HostKrbCfg) {
        $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "Cannot predict KrbEType usage. A previous query failed"

    #no common encryption type at all: Kerberos authentication will fail. log error
    } elseif ($commonItems.Count -eq 0) {
        if (($SvcKrbCfg -match 'RC4') -and -not ($HostKrbCfg -match 'RC4')) {
            #account RC4 only, but the local policy disabled RC4
            $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "RC4"
            $gsad | Add-Member -MemberType NoteProperty -Name "Error" -Value $RC4NoPolicysupMsg
        } else {
            #any other combination without overlap (e.g. account AES only, local policy RC4 only)
            $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "None (no common encryption type)"
            $gsad | Add-Member -MemberType NoteProperty -Name "Error" -Value "The service account and the local Kerberos policy have no encryption type in common. Kerberos authentication to AD FS will fail.`r`nAlign 'msds-supportedencryptiontypes' on the service account with the policy 'Network security: Configure encryption types allowed for Kerberos'. AES is recommended."
        }

    #common encryption types include AES --> AES is used
    } elseif ($commonItems -match 'AES') {
        $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "AES"

        #AES is used, but RC4/DES is still enabled on the service account --> educate: deprecated, remove it
        $weak = @($SvcKrbCfg | Where-Object { $_ -match '^(RC4|DES)' })
        if ($weak.Count -gt 0) {
            $gsad | Add-Member -MemberType NoteProperty -Name "Notice" -Value ([string]::Format("{0} is still enabled on the service account. It is deprecated and should be removed.`r`nRecommendation: set 'msds-supportedencryptiontypes' to 24 (AES only).{1}", ($weak -join ' and '), $fixHint))
        }

    #common encryption types but no AES (RC4 or even weaker) --> log warning and recommend AES
    } else {
        $gsad | Add-Member -MemberType NoteProperty -Name "KrbEType expected" -Value "RC4"
        $gsad | Add-Member -MemberType NoteProperty -Name "Warning" -Value $RC4NotSetMsg
    }
   }

   Return $gsad
}

#region WAP / farm TLS and time checks

function Test-WapAdfsTimeSkew {
    # Compares the system time of this WAP with the AD FS backend. Only relevant on a WAP server.
    # The backend time is taken from the Date header of an HTTP response; every response has one, also an error status.
    # The Date header has a resolution of one second.
    param(
        [int]$SkewErrorThreshold   = 300,   # seconds
        [int]$SkewWarningThreshold = 30,    # seconds
        [int]$TimeoutSeconds       = 10
    )
    $wapLabel = "This WAP ($env:COMPUTERNAME)"
    $w = [math]::Max(13, $wapLabel.Length)   # label width
    $out = @('AD FS time skew')

    # farm name from the proxy configuration; missing if this is no WAP or the proxy trust is not established
    # (in rare cases the WMI namespace is not registered, e.g. after a WMI repository rebuild)
    try {
        $farmhostname = (Get-CimInstance -Namespace root/ADFS -ClassName ProxyService -ErrorAction Stop).HostName
    } catch {
        $out += Format-ReportLines 'Result' "Error: Could not read the AD FS farm name from WMI (root/ADFS, ProxyService): $($_.Exception.Message)" $w
        return $out
    }
    if ([string]::IsNullOrEmpty($farmhostname)) {
        $out += Format-ReportLines 'Result' "Error: WMI (root/ADFS, ProxyService) returned no AD FS farm name. The proxy trust may not be established." $w
        return $out
    }
    $out += Format-ReportLines 'Farm name' $farmhostname $w

    # status text and Date header of one finished request
    $readResult = {
        param($task)
        if ($task.IsCanceled) { return @{ Text = "Error: No response within $TimeoutSeconds seconds."; Date = $null; Failed = $true } }
        if ($task.IsFaulted)  {
            # the HttpRequestException only says "An error occurred while sending the request"; the cause is in the inner exceptions
            $messages = @(); $ex = $task.Exception.InnerException
            while ($ex) { $m = $ex.Message.Trim(); if (-not $m.EndsWith('.')) { $m += '.' }; $messages += $m; $ex = $ex.InnerException }
            return @{ Text = "Error: $($messages -join ' ')"; Date = $null; Failed = $true }
        }
        $response = $task.Result
        try {
            $date = $response.Headers.Date
            $text = "HTTP $([int]$response.StatusCode)"
            if ($date) { $text += ", Date header $($date.UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss')) UTC" } else { $text += ", no Date header" }
            return @{ Text = $text; Date = $date }
        } finally { $response.Dispose() }
    }

    $url1 = "https://$farmhostname/adfs/services/trust/proxymex"
    $url2 = "https://127.0.0.1/adfs/services/trust/mex"
    $client = [System.Net.Http.HttpClient]::new()
    try {
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $client.DefaultRequestHeaders.UserAgent.ParseAdd("AD FS Tracing-Script")

        # 1: AD FS backend, proxy endpoint of the farm
        $req1 = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $url1)
        # 2: this WAP, local endpoint with the farm name as host header
        $req2 = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $url2)
        $req2.Headers.Host = $farmhostname

        $task1 = $client.SendAsync($req1)
        $task2 = $client.SendAsync($req2)
        # a failed request is reported per task below, so WaitAll's exception is not needed
        try { [void][System.Threading.Tasks.Task]::WaitAll(@($task1, $task2)) } catch { }
        $localNow = [datetime]::UtcNow

        $backend = & $readResult $task1
        $local   = & $readResult $task2
    } finally {
        $client.Dispose()
    }
    $out += Format-ReportLines 'AD FS backend' "$url1`r`n$($backend.Text)" $w
    $out += Format-ReportLines $wapLabel "$url2 (host $farmhostname)`r`n$($local.Text)" $w

    if ($backend.Failed) {
        $out += Format-ReportLines 'Result' "Test skipped. The request to the AD FS backend failed." $w
        return $out
    }
    if ($null -eq $backend.Date) {
        $out += Format-ReportLines 'Result' "Test skipped. The AD FS backend returned no Date header." $w
        return $out
    }

    # positive: the backend is later, so this WAP is behind; negative: this WAP is ahead
    $skewSeconds = [math]::Round(($backend.Date.UtcDateTime - $localNow).TotalSeconds)
    $absSeconds  = [math]::Abs($skewSeconds)
    $direction   = if ($skewSeconds -lt 0) { 'ahead of' } else { 'behind' }

    if ($absSeconds -gt $SkewErrorThreshold) {
        $result = "Error: The system time of this WAP is $absSeconds second(s) $direction the AD FS server. The limit is $SkewErrorThreshold seconds.`r`nSynchronize the time of both servers."
    } elseif ($absSeconds -ge $SkewWarningThreshold) {
        $result = "Warning: The system time of this WAP is $absSeconds second(s) $direction the AD FS server. The limit is $SkewErrorThreshold seconds.`r`nSynchronize the time of both servers."
    } else {
        $result = "Success: The system times of this WAP and the AD FS server differ by $absSeconds second(s)."
    }
    $out += Format-ReportLines 'Result' $result $w
    return $out
}

#region TLS helper functions
function Format-ReportLines {
    # "Label : value" with continuation lines of the value indented under the value
    param([string]$Label, [string]$Value, [int]$LabelWidth)
    $indent = ' ' * ($LabelWidth + 3)
    $parts = $Value -split "`r?`n"
    $out = @(('{0,-' + $LabelWidth + '} : {1}') -f $Label, $parts[0])
    foreach ($p in ($parts | Select-Object -Skip 1)) { $out += $indent + $p }
    $out
}

function Get-ClientTlsIssuerList {
    # Opens a TLS 1.2 connection and records the issuer list (CTL) the server sends when it asks for a client certificate.
    # No client certificate is sent, so the server may end the handshake afterwards; the issuer list is already known then.
    param(
        [string]$ConnectHost,      # host name or IP address to connect to
        [int]$Port,
        [string]$TlsHostName,      # name sent in the TLS handshake (SNI); selects the certificate binding on the server
        [int]$TimeoutSeconds = 10
    )
    $state = @{ Requested = $false; SelectCalls = 0; Issuers = @(); ServerCert = $null; PolicyErrors = $null; Sent = @(); Built = @() }

    # server certificate: accepted in any case, the validation result is only recorded.
    # ChainPolicy.ExtraStore holds the certificates the server sent in the handshake (checked against the lab WAP:
    # 3 sent, while the chain built on the client had 4 elements); ChainElements is the chain built on this computer.
    $validateServer = {
        param($origin, $cert, $chain, $policyErrors)
        if ($cert) { $state.ServerCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert) }
        $state.PolicyErrors = $policyErrors
        if ($chain) {
            $state.Sent  = @($chain.ChainPolicy.ExtraStore | ForEach-Object { [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($_) })
            $state.Built = @($chain.ChainElements | ForEach-Object { [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($_.Certificate) })
        }
        return $true
    }
    # .NET calls this once before the handshake (always with an empty list), and a second time when the server asks
    # for a client certificate; then $acceptableIssuers is the CTL sent by the server. Only the second call counts.
    # (Tested against the lab WAP: call 1 with 0 issuers, call 2 with 20. A resumed TLS session has no second call.)
    $selectClient = {
        param($origin, $targetHost, $localCerts, $remoteCert, $acceptableIssuers)
        $state.SelectCalls++
        if ($state.SelectCalls -lt 2) { return $null }
        $state.Requested = $true
        $state.Issuers = @($acceptableIssuers | Where-Object { $_ })
        if ($remoteCert -and -not $state.ServerCert) { $state.ServerCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($remoteCert) }
        return $null
    }
    $messagesOf = {
        param($exception)
        $messages = @(); $ex = $exception
        # skip PowerShell's "Exception calling ... with n argument(s)" wrapper, it repeats the inner message
        if ($ex -is [System.Management.Automation.MethodInvocationException] -and $ex.InnerException) { $ex = $ex.InnerException }
        while ($ex) { $m = $ex.Message.Trim(); if (-not $m.EndsWith('.')) { $m += '.' }; if ($messages -notcontains $m) { $messages += $m }; $ex = $ex.InnerException }
        $messages -join ' '
    }

    $result = [ordered]@{
        Endpoint = "${ConnectHost}:$Port"; Connected = $false; ConnectionError = $null; Handshake = $null; HandshakeError = $null
        CertThumbprint = $null; CertSubject = $null; CertNotAfter = $null; CertErrors = $null
        ClientCertificateRequested = $false; Issuers = @(); SentCerts = @(); BuiltChain = @()
    }
    $socket = $null; $stream = $null; $ssl = $null
    try {
        $socket = [System.Net.Sockets.Socket]::new([System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
        $connect = $socket.BeginConnect($ConnectHost, $Port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw "No connection within $TimeoutSeconds seconds." }
        $socket.EndConnect($connect)
        $result.Connected = $true

        $stream = [System.Net.Sockets.NetworkStream]::new($socket, $true)
        $stream.ReadTimeout  = $TimeoutSeconds * 1000
        $stream.WriteTimeout = $TimeoutSeconds * 1000
        $ssl = [System.Net.Security.SslStream]::new($stream, $false,
                    [System.Net.Security.RemoteCertificateValidationCallback]$validateServer,
                    [System.Net.Security.LocalCertificateSelectionCallback]$selectClient)
        try {
            $ssl.AuthenticateAsClient($TlsHostName, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
            $result.Handshake = 'Completed'
        } catch {
            $result.Handshake = 'Ended by the server or failed'
            $result.HandshakeError = & $messagesOf $_.Exception
        }
    } catch {
        $result.ConnectionError = & $messagesOf $_.Exception
    } finally {
        if ($ssl)    { $ssl.Dispose() }
        if ($stream) { $stream.Dispose() }
        if ($socket) { $socket.Dispose() }
    }

    if ($state.ServerCert) {
        $result.CertThumbprint = $state.ServerCert.Thumbprint
        $result.CertSubject    = $state.ServerCert.Subject
        $result.CertNotAfter   = $state.ServerCert.NotAfter.ToString('yyyy-MM-dd')
        if ($state.PolicyErrors -and $state.PolicyErrors -ne [System.Net.Security.SslPolicyErrors]::None) { $result.CertErrors = [string]$state.PolicyErrors }
    }
    $result.ClientCertificateRequested = $state.Requested
    $result.Issuers    = $state.Issuers
    $result.SentCerts  = @(Get-ChainOrder -Certificates $state.Sent -LeafThumbprint $result.CertThumbprint)
    $result.BuiltChain = $state.Built
    return [pscustomobject]$result
}

function Get-ChainOrder {
    # ExtraStore does not keep the order the server sent (seen reversed on a WAP), so sort by chain:
    # server certificate first, then each issuer (subject = issuer of the previous one); unlinked certificates at the end
    param($Certificates, [string]$LeafThumbprint)
    $rest = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($Certificates)) { if ($c) { $rest.Add($c) } }
    $ordered = @()
    $next = $rest | Where-Object { $_.Thumbprint -eq $LeafThumbprint } | Select-Object -First 1
    while ($next) {
        $ordered += $next
        [void]$rest.Remove($next)
        if ($next.Subject -eq $next.Issuer) { break }
        $issuer = $next.Issuer
        $next = $rest | Where-Object { $_.Subject -eq $issuer } | Select-Object -First 1
    }
    return @($ordered + @($rest))
}

function Get-ServerChainFindings {
    # checks the certificates a server sent in the TLS handshake; returns warning lines (none if all is as expected)
    # a certificate counts as root CA if it is self-signed (subject = issuer); a cross-signed CA with "Root" in its name is not
    param([string]$Side, $Result)
    $findings = @()
    $sent = @($Result.SentCerts | Where-Object { $_ })
    if ($sent.Count -eq 0) { return $findings }
    $leaf = $sent | Where-Object { $_.Thumbprint -eq $Result.CertThumbprint } | Select-Object -First 1
    if (-not $leaf) { $leaf = $sent[0] }
    $isRoot = { param($c) $c.Subject -eq $c.Issuer }

    if (& $isRoot $leaf) { $findings += "Warning: ${Side}: The server certificate is self-signed." }
    foreach ($c in ($sent | Where-Object { $_.Thumbprint -ne $leaf.Thumbprint -and (& $isRoot $_) })) {
        $findings += "Warning: ${Side}: The server also sends the root CA certificate '$(Get-IssuerShortName $c.Subject)'. Clients take the root CA from their own trusted root store, so it should not be sent."
    }
    if ($sent.Count -eq 1 -and -not (& $isRoot $leaf)) {
        # only the server certificate: fine if it is issued directly by a root CA (root = issuing CA), checked with the chain built here
        $built = @($Result.BuiltChain)
        if ($built.Count -ge 3) {
            $findings += "Warning: ${Side}: The server sends only its own certificate, not the certificate of its issuing CA '$(Get-IssuerShortName $built[1].Subject)'. Clients that do not have this CA certificate cannot build the chain."
        } elseif ($built.Count -lt 2) {
            $findings += "Warning: ${Side}: The server sends only its own certificate. Its issuing CA '$(Get-IssuerShortName $leaf.Issuer)' was not found on this computer, so it cannot be checked whether an issuing CA certificate is missing."
        }
    }
    return $findings
}

function Get-IssuerShortName {
    # short display name of an issuer DN: the CN, plus the DC parts in brackets (lab/enterprise CAs);
    # if the CN only repeats the organisation, the OU is added; without CN the OU (or O) is used
    param([string]$DistinguishedName)
    $rdns = @($DistinguishedName -split ',(?=(?:[^"]*"[^"]*")*[^"]*$)' | ForEach-Object { $_.Trim() })
    $value = { param($prefix) $r = $rdns | Where-Object { $_ -like "$prefix=*" } | Select-Object -First 1; if ($r) { $r.Substring($prefix.Length + 1).Trim('"') } }
    $cn = & $value 'CN'; $ou = & $value 'OU'; $o = & $value 'O'
    $dc = @($rdns | Where-Object { $_ -like 'DC=*' })
    if (-not $cn) { if ($ou) { return $ou } elseif ($o) { return $o } else { return $DistinguishedName } }
    if ($dc.Count) { return "$cn ($($dc -join ', '))" }
    if ($o -and $cn -eq $o -and $ou) { return "$cn ($ou)" }
    return $cn
}

function Get-SendTrustedIssuerListText {
    # value of SendTrustedIssuerList on this computer, for the empty issuer list notes
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL')
    $val = $null
    if ($key) { try { $val = $key.GetValue('SendTrustedIssuerList') } finally { $key.Dispose() } }
    if ($null -eq $val) { 'not set' } else { [string]$val }
}

function Get-ClientTlsEndpointName {
    # TlsClientPort 443 -> certauth.<farm name>, other ports (e.g. 49443) -> <farm name>
    param([string]$FarmName, [int]$Port)
    if ($Port -eq 443) { "certauth.$FarmName" } else { $FarmName }
}
#endregion

#region Registry export in .reg format (replaces regedit /e)
function Get-RegistryExport {
    # Reads a key with all subkeys, like "regedit /e". Returns:
    #   Exists : $false if the key could not be opened (then Lines holds only the header)
    #   Lines  : the .reg file text (Windows Registry Editor Version 5.00), one string per line
    #   Values : one entry per value (Key, Name, Type, Data) for the report / JSON
    #   Errors : subkeys that could not be read (they are left out of Lines, like an export without access)
    param([string]$Path)   # e.g. HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Cryptography
    $roots = @{ 'HKEY_LOCAL_MACHINE' = [Microsoft.Win32.Registry]::LocalMachine; 'HKEY_CURRENT_USER' = [Microsoft.Win32.Registry]::CurrentUser
                'HKEY_CLASSES_ROOT' = [Microsoft.Win32.Registry]::ClassesRoot; 'HKEY_USERS' = [Microsoft.Win32.Registry]::Users }
    $rootName, $subPath = $Path -split '\\', 2
    if (-not $roots.ContainsKey($rootName)) { throw "Unknown registry root '$rootName'. Use the full name, e.g. HKEY_LOCAL_MACHINE." }

    $lines  = [System.Collections.Generic.List[string]]::new()
    $values = [System.Collections.Generic.List[object]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()
    $lines.Add('Windows Registry Editor Version 5.00')
    $lines.Add('')

    # "name"=hex(n):xx,xx,... wrapped like regedit: a line ends with "\" once it passes column 76
    $hexValue = {
        param([string]$prefix, [byte[]]$bytes)
        $sb = [System.Text.StringBuilder]::new($prefix)
        $pos = $prefix.Length
        for ($i = 0; $i -lt $bytes.Length; $i++) {
            [void]$sb.Append($bytes[$i].ToString('x2')); $pos += 2
            if ($i -lt $bytes.Length - 1) {
                [void]$sb.Append(','); $pos++
                if ($pos -gt 76) { [void]$sb.Append("\`r`n  "); $pos = 2 }
            }
        }
        $sb.ToString() -split "`r`n"
    }
    $quote = { param([string]$s) '"' + $s.Replace('\', '\\').Replace('"', '\"') + '"' }

    $walk = {
        param($key, [string]$fullName)
        $lines.Add("[$fullName]")
        # default value first, then the others in registry order (as regedit does)
        $names = @($key.GetValueNames())
        $names = @($names | Where-Object { $_ -eq '' }) + @($names | Where-Object { $_ -ne '' })
        foreach ($n in $names) {
            $kind = $key.GetValueKind($n)
            $data = $key.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $label = if ($n -eq '') { '@' } else { & $quote $n }
            switch ($kind) {
                'String' {
                    $lines.Add("$label=$(& $quote $data)"); $type = 'REG_SZ'; $show = [string]$data }
                'DWord' {
                    $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$data), 0)
                    $lines.Add("$label=dword:$($u.ToString('x8'))"); $type = 'REG_DWORD'; $show = "$u (0x$($u.ToString('x8')))" }
                'QWord' {
                    foreach ($l in (& $hexValue "$label=hex(b):" ([BitConverter]::GetBytes([long]$data)))) { $lines.Add($l) }
                    $u = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$data), 0)
                    $type = 'REG_QWORD'; $show = "$u (0x$($u.ToString('x16')))" }
                'ExpandString' {
                    foreach ($l in (& $hexValue "$label=hex(2):" ([System.Text.Encoding]::Unicode.GetBytes([string]$data + "`0")))) { $lines.Add($l) }
                    $type = 'REG_EXPAND_SZ'; $show = [string]$data }
                'MultiString' {
                    $bytes = [System.Text.Encoding]::Unicode.GetBytes((@($data | ForEach-Object { "$_`0" }) -join '') + "`0")
                    foreach ($l in (& $hexValue "$label=hex(7):" $bytes)) { $lines.Add($l) }
                    $type = 'REG_MULTI_SZ'; $show = @($data) -join "`r`n" }
                'Binary' {
                    foreach ($l in (& $hexValue "$label=hex:" ([byte[]]$data))) { $lines.Add($l) }
                    $type = 'REG_BINARY'; $show = (@([byte[]]$data | ForEach-Object { $_.ToString('x2') }) -join ' ') }
                default {
                    # REG_NONE and rare types: .NET gives the raw bytes, but not always the type number
                    $bytes = if ($data -is [byte[]]) { $data } else { [byte[]]@() }
                    $num = if ($kind -eq 'None') { '0' } else { '?' }
                    foreach ($l in (& $hexValue "$label=hex(${num}):" $bytes)) { $lines.Add($l) }
                    $type = "type $kind"; $show = (@($bytes | ForEach-Object { $_.ToString('x2') }) -join ' ') }
            }
            $values.Add([pscustomobject][ordered]@{ Key = $fullName; Name = $(if ($n -eq '') { '(Default)' } else { $n }); Type = $type; Data = $show })
        }
        $lines.Add('')
        foreach ($sub in $key.GetSubKeyNames()) {
            $child = $null
            try { $child = $key.OpenSubKey($sub) } catch { $errors.Add("$fullName\$sub : $($_.Exception.GetBaseException().Message)") }
            if ($child) { try { & $walk $child "$fullName\$sub" } finally { $child.Dispose() } }
        }
    }

    $top = $null
    try { $top = $roots[$rootName].OpenSubKey($subPath) } catch { $errors.Add("$Path : $($_.Exception.GetBaseException().Message)") }
    if ($top) { try { & $walk $top $Path } finally { $top.Dispose() } }
    elseif (-not $errors.Count) { $errors.Add("$Path : key does not exist") }
    [pscustomobject]@{ Path = $Path; Exists = [bool]$top; Lines = $lines; Values = $values; Errors = $errors }
}

function Save-RegistryExport {
    # writes the .reg text like regedit: UTF-16 LE with BOM, CRLF, ending with an empty line
    param($Export, [string]$File)
    [IO.File]::WriteAllText($File, (($Export.Lines -join "`r`n") + "`r`n"), [System.Text.Encoding]::Unicode)
}
#endregion

#region Report helper: structure and writers (HTML, JSON, txt)
# A report has sections; a section has fields (label/value), tables (rows with optional row or cell status),
# notes, findings (severity + text) and expandable details. Checks only fill the structure; Save-DiagReport writes it.
# Severity / status values: Error, Warning, Skipped, Success, Information.

function New-DiagReport {
    param([string]$Title, [string]$Role)
    [pscustomobject][ordered]@{
        Title        = $Title
        ComputerName = $env:COMPUTERNAME
        Role         = $Role
        Created      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Sections     = [System.Collections.Generic.List[object]]::new()
    }
}

function New-DiagSection {
    param([string]$Id, [string]$Title)
    [pscustomobject][ordered]@{
        Id       = $Id
        Title    = $Title
        Status   = $null     # set by Save-DiagReport from the findings
        Fields   = [System.Collections.Generic.List[object]]::new()
        Tables   = [System.Collections.Generic.List[object]]::new()
        Notes    = [System.Collections.Generic.List[string]]::new()
        Findings = [System.Collections.Generic.List[object]]::new()
        Details  = [System.Collections.Generic.List[object]]::new()
        Data     = $null     # optional raw data for the JSON file (not shown in HTML / txt)
    }
}

function Add-DiagField {
    param($Section, [string]$Label, [string]$Value)
    $Section.Fields.Add([pscustomobject][ordered]@{ Label = $Label; Value = $Value })
}

function Add-DiagFinding {
    param($Section, [ValidateSet('Error', 'Warning', 'Skipped', 'Success', 'Information')][string]$Severity, [string]$Text)
    $Section.Findings.Add([pscustomobject][ordered]@{ Severity = $Severity; Text = $Text })
}

function Add-DiagFindingText {
    # for texts that start with "Warning: ", "Error: " ... (e.g. from Get-ServerChainFindings)
    param($Section, [string]$Text)
    if ($Text -match '^(?s)(Error|Warning|Success|Information): (.*)$') { Add-DiagFinding $Section $Matches[1] $Matches[2] }
    else { Add-DiagFinding $Section 'Information' $Text }
}

function New-DiagTable {
    param([string]$Title, [string[]]$Columns, [string]$Note)
    [pscustomobject][ordered]@{
        Title   = $Title
        Columns = $Columns
        Rows    = [System.Collections.Generic.List[object]]::new()
        Note    = $Note
    }
}

function Add-DiagRow {
    # Status colours the whole row; CellStatus (same order as the cells) colours single cells and wins over Status
    param($Table, [object[]]$Cells, [string]$Status, [string[]]$CellStatus)
    $Table.Rows.Add([pscustomobject][ordered]@{
        Cells      = @($Cells | ForEach-Object { [string]$_ })
        Status     = $(if ($Status) { $Status } else { $null })
        CellStatus = $(if ($CellStatus) { $CellStatus } else { $null })
    })
}

function Add-DiagDetails {
    # expandable part of a section (HTML <details>); holds one table or a preformatted text.
    # A text is only written to the HTML file, not to the JSON file (put the data into Section.Data instead).
    param($Section, [string]$Title, $Table, [string]$Text)
    $Section.Details.Add([pscustomobject][ordered]@{ Title = $Title; Table = $Table; Text = $(if ($Text) { $Text } else { $null }) })
}

function New-DiagDetailsGroup {
    # list of expandable entries (e.g. one per server), added to Section.Tables so it keeps its place between the tables
    param([string]$Title)
    [pscustomobject][ordered]@{ Title = $Title; Items = [System.Collections.Generic.List[object]]::new() }
}

function Add-DiagDetailsItem {
    # one entry: Title is the always visible line, Table the expanded content (none: the line cannot be expanded);
    # Status colours the line
    param($Group, [string]$Title, $Table, [string]$Status)
    $Group.Items.Add([pscustomobject][ordered]@{ Title = $Title; Status = $(if ($Status) { $Status } else { $null }); Table = $Table })
}

function Get-DiagSectionStatus {
    # worst severity of the findings; Information does not count; no findings -> Information
    param($Section)
    $rank = @{ Error = 4; Warning = 3; Skipped = 2; Success = 1 }
    $worst = $Section.Findings | Where-Object { $rank.ContainsKey($_.Severity) } | Sort-Object { $rank[$_.Severity] } -Descending | Select-Object -First 1
    if ($worst) { $worst.Severity } else { 'Information' }
}

function ConvertTo-DiagHtml {
    param($Report)
    $enc = { param($s) ([System.Net.WebUtility]::HtmlEncode([string]$s)) -replace "`r?`n", '<br>' }
    $css = @'
body{font-family:"Segoe UI",Arial,sans-serif;font-size:14px;margin:20px;color:#222}
h1{font-size:22px;margin-bottom:4px} h2{font-size:18px;margin-top:36px;border-bottom:2px solid #ccc;padding-bottom:4px}
h3{font-size:15px;margin:18px 0 4px 0}
table{border-collapse:collapse} th,td{border:1px solid #ccc;padding:3px 8px;text-align:left;vertical-align:top;white-space:nowrap}
th{background:#eee}
table.fields th{background:#f6f6f6;font-weight:600}
.wrap{margin:4px 0}
.wrap thead th{position:sticky;top:0;z-index:2}
.wrap td:first-child{position:sticky;left:0;background:#fff;z-index:1}
.wrap thead th:first-child{left:0;z-index:3}
td.s-Error,.wrap td.s-Error,li.s-Error,span.s-Error{background:#f8d7da}
td.s-Warning,.wrap td.s-Warning,li.s-Warning,span.s-Warning{background:#fff3cd}
td.s-Success,.wrap td.s-Success,li.s-Success,span.s-Success{background:#d4edda}
td.s-Information,.wrap td.s-Information,li.s-Information,span.s-Information{background:#e8f0fe}
td.s-Skipped,.wrap td.s-Skipped,li.s-Skipped,span.s-Skipped{background:#eeeeee}
.badge{font-size:13px;padding:2px 8px;margin-left:8px;border:1px solid #bbb;border-radius:3px}
ul.findings,ul.notes{padding-left:0;list-style:none} ul.findings li,ul.notes li{padding:4px 8px;margin:3px 0;border:1px solid #ddd}
p.note{color:#555;margin:2px 0 10px 0}
details{margin:10px 0} summary{cursor:pointer;font-weight:600}
details.item,div.item{margin:3px 0;border:1px solid #ddd} details.item summary,div.item{padding:4px 8px}
div.item{padding-left:24px;font-weight:600} details.item .wrap{margin:4px 8px 8px 24px}
summary.s-Warning,div.item.s-Warning{background:#fff3cd} summary.s-Error,div.item.s-Error{background:#f8d7da}
pre{font-family:Consolas,"Courier New",monospace;font-size:12px;background:#f8f8f8;border:1px solid #ddd;padding:6px 8px;overflow:auto;max-height:75vh;margin:4px 0}
'@
    $tableHtml = {
        param($t)
        $h = ''
        if ($t.Title) { $h += "<h3>$(& $enc $t.Title)</h3>" }
        $h += '<div class="wrap"><table><thead><tr>'
        foreach ($c in $t.Columns) { $h += "<th>$(& $enc $c)</th>" }
        $h += '</tr></thead><tbody>'
        foreach ($r in $t.Rows) {
            $h += '<tr>'
            for ($i = 0; $i -lt $r.Cells.Count; $i++) {
                $st = $null
                if ($r.CellStatus -and $i -lt $r.CellStatus.Count -and $r.CellStatus[$i]) { $st = $r.CellStatus[$i] } elseif ($r.Status) { $st = $r.Status }
                $cls = if ($st) { " class=""s-$st""" } else { '' }
                $h += "<td$cls>$(& $enc $r.Cells[$i])</td>"
            }
            $h += '</tr>'
        }
        $h += '</tbody></table></div>'
        if ($t.Note) { $h += "<p class=""note"">$(& $enc $t.Note)</p>" }
        $h
    }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<!DOCTYPE html><html><head><meta charset=""utf-8""><title>$(& $enc $Report.Title)</title><style>$css</style></head><body>")
    [void]$sb.Append("<h1>$(& $enc $Report.Title)</h1>")
    [void]$sb.Append('<table class="fields">')
    foreach ($f in @(@('Computer', $Report.ComputerName), @('Role', $Report.Role), @('Created', $Report.Created))) {
        [void]$sb.Append("<tr><th>$(& $enc $f[0])</th><td>$(& $enc $f[1])</td></tr>")
    }
    [void]$sb.Append('</table>')
    # overview: one line per check
    [void]$sb.Append('<h2>Overview</h2><table><thead><tr><th>Check</th><th>Result</th></tr></thead><tbody>')
    foreach ($s in $Report.Sections) {
        [void]$sb.Append("<tr><td><a href=""#$(& $enc $s.Id)"">$(& $enc $s.Title)</a></td><td class=""s-$($s.Status)"">$(& $enc $s.Status)</td></tr>")
    }
    [void]$sb.Append('</tbody></table>')
    foreach ($s in $Report.Sections) {
        [void]$sb.Append("<h2 id=""$(& $enc $s.Id)"">$(& $enc $s.Title)<span class=""badge s-$($s.Status)"">$(& $enc $s.Status)</span></h2>")
        if ($s.Fields.Count) {
            [void]$sb.Append('<table class="fields">')
            foreach ($f in $s.Fields) { [void]$sb.Append("<tr><th>$(& $enc $f.Label)</th><td>$(& $enc $f.Value)</td></tr>") }
            [void]$sb.Append('</table>')
        }
        if ($s.Findings.Count) {
            [void]$sb.Append('<h3>Result</h3><ul class="findings">')
            foreach ($f in $s.Findings) { [void]$sb.Append("<li class=""s-$($f.Severity)""><b>$(& $enc $f.Severity):</b> $(& $enc $f.Text)</li>") }
            [void]$sb.Append('</ul>')
        }
        foreach ($t in $s.Tables) {
            if (-not $t.PSObject.Properties['Items']) { [void]$sb.Append((& $tableHtml $t)); continue }
            # details group: one expandable entry per item
            if ($t.Title) { [void]$sb.Append("<h3>$(& $enc $t.Title)</h3>") }
            foreach ($it in $t.Items) {
                $cls = if ($it.Status) { " class=""s-$($it.Status)""" } else { '' }
                if ($it.Table) { [void]$sb.Append("<details class=""item""><summary$cls>$(& $enc $it.Title)</summary>$(& $tableHtml $it.Table)</details>") }
                else { [void]$sb.Append("<div class=""item$(if ($it.Status) { " s-$($it.Status)" })"">$(& $enc $it.Title)</div>") }
            }
        }
        if ($s.Notes.Count) {
            [void]$sb.Append('<h3>Notes</h3><ul class="notes">')
            foreach ($n in $s.Notes) { [void]$sb.Append("<li>$(& $enc $n)</li>") }
            [void]$sb.Append('</ul>')
        }
        foreach ($d in $s.Details) {
            [void]$sb.Append("<details><summary>$(& $enc $d.Title)</summary>")
            if ($d.Table) { [void]$sb.Append((& $tableHtml $d.Table)) }
            if ($d.Text)  { [void]$sb.Append("<pre>$([System.Net.WebUtility]::HtmlEncode($d.Text))</pre>") }
            [void]$sb.Append('</details>')
        }
    }
    [void]$sb.Append('</body></html>')
    $sb.ToString()
}

function ConvertTo-DiagText {
    # fallback: header, and per section the fields, notes and findings (no tables)
    param($Report, [string]$BaseName)
    $lines = @($Report.Title, '')
    $lines += Format-ReportLines 'Computer' $Report.ComputerName 8
    $lines += Format-ReportLines 'Role'     $Report.Role 8
    $lines += Format-ReportLines 'Created'  $Report.Created 8
    $lines += ''
    $lines += "Full report: open $BaseName.html in a browser."
    $lines += 'Summary of all data as text: copy the following lines into PowerShell in this folder.'
    $lines += ''
    # command that prints the JSON file as text: sections with status and findings, then every table (also those of expandable entries)
    $command = @'
$r = Get-Content -Raw .\<BASENAME>.json | ConvertFrom-Json
foreach ($s in $r.Sections) {
    "`n=== $($s.Title): $($s.Status) ==="
    $s.Findings | ForEach-Object { "$($_.Severity): $($_.Text)" }
    foreach ($t in $s.Tables) {
        $parts = if ($t.Items) { $t.Items | ForEach-Object { [pscustomobject]@{ Head = "$($t.Title) - $($_.Title)"; Table = $_.Table } } }
                 else { [pscustomobject]@{ Head = $t.Title; Table = $t } }
        foreach ($p in $parts) {
            "`n-- $($p.Head)"
            if ($p.Table) {
                ($p.Table.Rows | ForEach-Object { $row = [ordered]@{}; for ($i = 0; $i -lt $p.Table.Columns.Count; $i++) { $row[$p.Table.Columns[$i]] = $_.Cells[$i] }; [pscustomobject]$row } |
                    Format-Table -AutoSize -Wrap | Out-String -Width 250).Trim()
            }
        }
    }
}
'@
    $lines += @($command.Replace('<BASENAME>', $BaseName) -split "`r?`n")
    foreach ($s in $Report.Sections) {
        $lines += ''
        $lines += "== $($s.Title) =="
        $w = [math]::Max(6, (@($s.Fields | ForEach-Object { $_.Label.Length }) + 6 | Measure-Object -Maximum).Maximum)
        foreach ($f in $s.Fields) { $lines += Format-ReportLines $f.Label $f.Value $w }
        foreach ($n in $s.Notes) { $lines += $n }
        $result = ($s.Findings | ForEach-Object { "$($_.Severity): $($_.Text)" }) -join "`r`n"
        if (-not $result) { $result = 'Information: no result.' }
        $lines += Format-ReportLines 'Result' $result $w
    }
    $lines
}

function Save-DiagReport {
    # writes <Path>\<FolderName>\<COMPUTERNAME>-<FolderName>.html / .json / .txt (UTF-8 with BOM); returns the folder
    param($Report, [string]$Path, [string]$FolderName = 'TLS-Diagnostics')
    # full path: the .NET file methods resolve a relative path against the process directory, not the PowerShell location
    $Path = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    foreach ($s in $Report.Sections) { $s.Status = Get-DiagSectionStatus $s }
    $folder = Join-Path $Path $FolderName
    if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
    $base = "$($Report.ComputerName)-$FolderName"
    $utf8 = New-Object System.Text.UTF8Encoding($true)
    [IO.File]::WriteAllText((Join-Path $folder "$base.html"), (ConvertTo-DiagHtml $Report), $utf8)
    # JSON: details texts left out (they repeat Section.Data as text, e.g. the registry exports)
    $json = [pscustomobject][ordered]@{
        Title = $Report.Title; ComputerName = $Report.ComputerName; Role = $Report.Role; Created = $Report.Created
        Sections = @($Report.Sections | ForEach-Object {
            [pscustomobject][ordered]@{
                Id = $_.Id; Title = $_.Title; Status = $_.Status; Fields = $_.Fields; Tables = $_.Tables; Notes = $_.Notes; Findings = $_.Findings
                Details = [object[]]@($_.Details | Where-Object { $_.Table } | ForEach-Object { [pscustomobject][ordered]@{ Title = $_.Title; Table = $_.Table } })
                Data = $_.Data
            } })
    }
    [IO.File]::WriteAllText((Join-Path $folder "$base.json"), ($json | ConvertTo-Json -Depth 10), $utf8)
    [IO.File]::WriteAllLines((Join-Path $folder "$base.txt"), [string[]](ConvertTo-DiagText $Report $base), $utf8)
    $folder
}
#endregion

#region TLS checks: client certificate issuer list (CTL)

function Add-ClientTlsComparison {
    # Fills a section with the TLS connections to the client certificate endpoint of several servers.
    # Servers: list of @{ Label; Result = Get-ClientTlsIssuerList; EmptyListNote; Optional = $true for servers that
    #          may be unreachable on purpose (other WAP servers): no connection is information, not a warning }
    param($Section, [object[]]$Servers)

    # connections, one row per server
    $conn = New-DiagTable -Title 'Connections' -Columns 'Server', 'Connected to', 'Connection', 'TLS handshake', 'Server certificate', 'Valid until', 'Client certificate asked', 'Issuers sent'
    foreach ($s in $Servers) {
        $r = $s.Result
        $status = if (-not $r.Connected) { if ($s.Optional) { 'Information' } else { 'Error' } } else { $null }
        Add-DiagRow $conn @(
            $s.Label, $r.Endpoint
            $(if ($r.Connected) { 'Connected' } else { 'Failed' })
            $(if ($r.Handshake) { $r.Handshake } else { 'not started' })
            $(if ($r.CertThumbprint) { $r.CertThumbprint } else { 'not received' })
            $(if ($r.CertNotAfter) { $r.CertNotAfter } else { 'not received' })
            $(if (-not $r.Connected) { 'not known' } elseif ($r.ClientCertificateRequested) { 'yes' } else { 'no' })
            $(if ($r.ClientCertificateRequested) { [string]$r.Issuers.Count } else { 'none' })
        ) -Status $status
    }
    $Section.Tables.Add($conn)

    # details that do not fit into the table
    foreach ($s in $Servers) {
        if ($s.Result.ConnectionError) { $Section.Notes.Add("$($s.Label): connection error: $($s.Result.ConnectionError)") }
        if ($s.Result.HandshakeError)  { $Section.Notes.Add("$($s.Label): TLS handshake: $($s.Result.HandshakeError)") }
        if ($s.Result.CertErrors)      { $Section.Notes.Add("$($s.Label): server certificate validation errors: $($s.Result.CertErrors)") }
        if ($s.Result.ClientCertificateRequested -and $s.Result.Issuers.Count -eq 0) { $Section.Notes.Add("$($s.Label): empty issuer list. $($s.EmptyListNote)") }
        # a resumed TLS session and a binding without client certificate negotiation look the same from the client
        if ($s.Result.Connected -and $s.Result.Handshake -and -not $s.Result.ClientCertificateRequested) {
            $Section.Notes.Add("$($s.Label): the server did not ask for a client certificate. Either the TLS session of an earlier connection from this PowerShell process to the same server was resumed (run the check again in a new PowerShell window), or client certificate negotiation is not enabled on the binding (netsh http show sslcert).")
        }
    }

    # certificates sent in the TLS handshake, in chain order: one expandable entry per server, marked if its chain has a warning
    $certs = New-DiagDetailsGroup 'Certificates sent in the TLS handshake'
    $listed = @(); $chainFindings = @()
    foreach ($s in $Servers) {
        $sent  = @($s.Result.SentCerts | Where-Object { $_ })
        $found = @(Get-ServerChainFindings $s.Label $s.Result)
        $chainFindings += $found
        $same = $null
        if ($sent.Count) { $same = $listed | Where-Object { ($_.Result.SentCerts.Thumbprint -join ',') -eq ($sent.Thumbprint -join ',') } | Select-Object -First 1 }
        $t = $null
        if ($sent.Count) {
            $t = New-DiagTable -Columns 'No.', 'Certificate', 'Issued by'
            $i = 0
            foreach ($c in $sent) { $i++; Add-DiagRow $t @($i, (Get-IssuerShortName $c.Subject), (Get-IssuerShortName $c.Issuer)) }
        }
        $title = if ($sent.Count -eq 0) { "$($s.Label): none received" }
                 elseif ($same) { "$($s.Label): $($sent.Count) certificate(s), the same as $($same.Label)" }
                 else { "$($s.Label): $($sent.Count) certificate(s)" }
        if ($sent.Count -and -not $same) { $listed += $s }
        Add-DiagDetailsItem $certs $title $t -Status $(if ($found | Where-Object { $_ -like 'Warning:*' }) { 'Warning' })
    }
    $Section.Tables.Add($certs)

    # which servers are compared: optional servers without connection are left out as information
    $reached  = @($Servers | Where-Object { -not ($_.Optional -and -not $_.Result.Connected) })
    $notTried = @($Servers | Where-Object { $_.Optional -and -not $_.Result.Connected })
    $noList   = @($reached | Where-Object { -not $_.Result.ClientCertificateRequested })
    $compared = @($reached | Where-Object { $_.Result.ClientCertificateRequested })
    $notTriedFindings = foreach ($s in $notTried) {
        $why = if ($s.Result.ConnectionError) { $s.Result.ConnectionError } else { 'no connection.' }
        "Not checked from this server: $($s.Label). $why"
    }

    if ($compared.Count -lt 2) {
        $who = if ($reached.Count -eq 2) { 'both servers' } else { 'at least two servers' }
        Add-DiagFinding $Section 'Skipped' "The issuer list was not received from $who, so the lists were not compared."
        foreach ($f in $chainFindings) { Add-DiagFindingText $Section $f }
        foreach ($f in $notTriedFindings) { Add-DiagFinding $Section 'Information' $f }
        return
    }
    $scope = if ($noList.Count -or $notTried.Count) { if ($compared.Count -eq 2) { 'both compared servers' } else { 'all compared servers' } }
             else { if ($compared.Count -eq 2) { 'both servers' } else { 'all servers' } }

    # issuer table, one yes/no column per compared server: issuers not sent by every server first, then the shared ones
    # (Select-Object -Unique compares case-sensitively, like -ccontains below)
    $all = @($compared | ForEach-Object { $_.Result.Issuers } | Select-Object -Unique)
    $entries = foreach ($dn in $all) {
        $in = @($compared | ForEach-Object { $_.Result.Issuers -ccontains $dn })
        $pattern = ($in | ForEach-Object { if ($_) { 'y' } else { 'n' } }) -join ''
        [pscustomobject]@{ Dn = $dn; Name = Get-IssuerShortName $dn; In = $in; Shared = $pattern -notmatch 'n'; Pattern = $pattern }
    }
    $entries | Group-Object Name | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Group | ForEach-Object { $_.Name = $_.Dn } }
    $entries = @($entries | Sort-Object Shared, @{ Expression = 'Pattern'; Descending = $true }, Name)
    if ($entries.Count) {
        # column headers: host name without domain ("adfs1.contoso.com (this server)" -> "adfs1 (this server)");
        # full labels if two short names would be the same. The full names are in the Connections table.
        $hosts = @(); $heads = @()
        foreach ($s in $compared) {
            if ($s.Label -notmatch '^\d+\.\d+\.\d+\.\d+' -and $s.Label -match '^([^.\s]+)\.\S+(.*)$') { $hosts += $Matches[1]; $heads += $Matches[1] + $Matches[2] }
            else { $hosts += $s.Label; $heads += $s.Label }
        }
        if (@($hosts | Sort-Object -Unique).Count -ne $hosts.Count) { $heads = @($compared | ForEach-Object { $_.Label }) }
        $ctl = New-DiagTable -Columns (@('Issuer') + $heads)
        foreach ($e in $entries) {
            $cells = @($e.Name) + @($e.In | ForEach-Object { if ($_) { 'yes' } else { 'no' } })
            $cellStatus = @($null) + @($e.In | ForEach-Object { if ($_) { $null } else { 'Warning' } })
            Add-DiagRow $ctl $cells -CellStatus $cellStatus
        }
        # expandable like the certificates; the line is marked if the lists differ
        $diff = @($entries | Where-Object { -not $_.Shared }).Count
        $ctlGroup = New-DiagDetailsGroup 'Issuer list (CTL)'
        $ctlTitle = if ($diff) { "$($entries.Count) issuer(s), $diff not sent by every server" } else { "$($entries.Count) issuer(s), sent by every server" }
        Add-DiagDetailsItem $ctlGroup $ctlTitle $ctl -Status $(if ($diff) { 'Warning' })
        $Section.Tables.Add($ctlGroup)
        $full = New-DiagTable -Columns 'Issuer', 'Distinguished name'
        foreach ($e in ($entries | Sort-Object Name)) { Add-DiagRow $full @((Get-IssuerShortName $e.Dn), $e.Dn) }
        Add-DiagDetails $Section 'Issuer names in full' $full
    }

    # result; an empty issuer list is not expected, the causes are in the notes
    $empty = @($compared | Where-Object { $_.Result.Issuers.Count -eq 0 })
    if ($empty.Count -eq $compared.Count) {
        Add-DiagFinding $Section 'Warning' "The issuer list of $scope is empty."
    } elseif ($empty.Count) {
        foreach ($e in $empty) { Add-DiagFinding $Section 'Warning' "$($e.Label) sends an empty issuer list." }
    } elseif (@($entries | Where-Object { -not $_.Shared }).Count -eq 0) {
        Add-DiagFinding $Section 'Success' "The issuer lists of $scope are the same ($($all.Count) issuer(s))."
    } else {
        Add-DiagFinding $Section 'Warning' "The issuer lists (CTL) differ. See the table 'Issuer list (CTL)'."
    }
    if ($noList.Count) { Add-DiagFinding $Section 'Warning' "Not compared, no issuer list received: $(($noList | ForEach-Object { $_.Label }) -join ', ')." }
    foreach ($f in $chainFindings) { Add-DiagFindingText $Section $f }
    foreach ($f in $notTriedFindings) { Add-DiagFinding $Section 'Information' $f }
}

function Get-WapClientTlsSection {
    # WAP: client certificate endpoint of the AD FS backend, of this WAP, and of the other WAP servers of the configuration
    param([int]$TimeoutSeconds = 10, [int]$OtherWapTimeoutSeconds = 3)
    $section = New-DiagSection 'ctl-wap' 'Client certificate issuer list (CTL) - WAP and AD FS backend'
    try {
        $proxy = Get-CimInstance -Namespace root/ADFS -ClassName ProxyService -ErrorAction Stop
    } catch {
        Add-DiagFinding $section 'Error' "Could not read the proxy configuration from WMI (root/ADFS, ProxyService): $($_.Exception.Message)"
        return $section
    }
    if ([string]::IsNullOrEmpty($proxy.HostName) -or -not $proxy.TlsClientPort) {
        Add-DiagFinding $section 'Error' 'WMI (root/ADFS, ProxyService) returned no farm name or no TlsClientPort. The proxy trust may not be established.'
        return $section
    }
    $port    = [int]$proxy.TlsClientPort
    $tlsHost = Get-ClientTlsEndpointName $proxy.HostName $port
    Add-DiagField $section 'Farm name' $proxy.HostName
    Add-DiagField $section 'Endpoint'  "${tlsHost}:$port (TlsClientPort $port)"

    # other WAP servers: names as listed in the WAP configuration, this server left out
    $others = @()
    try {
        $others = @((Get-WebApplicationProxyConfiguration -ErrorAction Stop).ConnectedServersName |
            Where-Object { $_ -and $_.Split('.')[0] -ne $env:COMPUTERNAME } | Sort-Object -Unique)
        Add-DiagField $section 'Other WAP servers' $(if ($others.Count) { $others -join ', ' } else { 'none listed' })
    } catch {
        Add-DiagField $section 'Other WAP servers' 'not read'
        $section.Notes.Add("Other WAP servers: Get-WebApplicationProxyConfiguration failed: $($_.Exception.Message)")
    }

    $schannelKey = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $servers = @(
        @{ Label = 'AD FS backend'
           Result = Get-ClientTlsIssuerList -ConnectHost $tlsHost -Port $port -TlsHostName $tlsHost -TimeoutSeconds $TimeoutSeconds
           # TLS inspection only applies to the backend connection; this WAP is reached over 127.0.0.1
           EmptyListNote = "Possible causes: TLS inspection between this WAP and the AD FS backend, or SendTrustedIssuerList not set or 0 on the AD FS backend ($schannelKey)." }
        @{ Label = "This WAP ($env:COMPUTERNAME)"
           Result = Get-ClientTlsIssuerList -ConnectHost '127.0.0.1' -Port $port -TlsHostName $tlsHost -TimeoutSeconds $TimeoutSeconds
           EmptyListNote = "Possible cause: SendTrustedIssuerList not set or 0 ($schannelKey). Value on this WAP: $(Get-SendTrustedIssuerListText)." }
    )
    foreach ($name in $others) {
        # DNS, hosts files and firewalls between WAP servers are often not set up for this, so no connection is information only
        $servers += @{ Label = $name; Optional = $true
                       Result = Get-ClientTlsIssuerList -ConnectHost $name -Port $port -TlsHostName $tlsHost -TimeoutSeconds $OtherWapTimeoutSeconds
                       EmptyListNote = "Possible cause: SendTrustedIssuerList not set or 0 on that WAP ($schannelKey)." }
    }
    Add-ClientTlsComparison $section $servers
    $section
}

function Get-FarmClientTlsSection {
    # AD FS primary node, 2016 and later: client certificate endpoint of all farm nodes. Endpoint from Get-AdfsProperties
    # (TlsClientPort), not from the http.sys bindings: certauth.<farm>:443 and <farm>:49443 can both be registered.
    param([int]$TimeoutSeconds = 10)
    $section = New-DiagSection 'ctl-farm' 'Client certificate issuer list (CTL) - AD FS farm nodes'
    try {
        $props = Get-AdfsProperties -ErrorAction Stop
        $nodes = @((Get-AdfsFarmInformation -ErrorAction Stop).FarmNodes | ForEach-Object { $_.FQDN } | Where-Object { $_ } | Sort-Object -Unique)
    } catch {
        Add-DiagFinding $section 'Error' "Could not read the farm configuration (Get-AdfsProperties, Get-AdfsFarmInformation): $($_.Exception.Message)"
        return $section
    }
    if ([string]::IsNullOrEmpty($props.HostName) -or -not $props.TlsClientPort) {
        Add-DiagFinding $section 'Error' 'Get-AdfsProperties returned no farm name (HostName) or no TlsClientPort.'
        return $section
    }
    $port    = [int]$props.TlsClientPort
    $tlsHost = Get-ClientTlsEndpointName $props.HostName $port
    Add-DiagField $section 'Farm name'  $props.HostName
    Add-DiagField $section 'Endpoint'   "${tlsHost}:$port (TlsClientPort $port)"
    Add-DiagField $section 'Farm nodes' ($nodes -join ', ')
    if ($nodes.Count -lt 2) {
        Add-DiagFinding $section 'Skipped' 'The farm has only one node, there is nothing to compare.'
        return $section
    }
    $schannelKey = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $servers = foreach ($fqdn in $nodes) {
        $isThis = $fqdn.Split('.')[0] -eq $env:COMPUTERNAME
        $note = "Possible cause: SendTrustedIssuerList not set or 0 on that node ($schannelKey)."
        if ($isThis) { $note += " Value on this server: $(Get-SendTrustedIssuerListText)." }
        @{ Label  = $(if ($isThis) { "$fqdn (this server)" } else { $fqdn })
           Result = Get-ClientTlsIssuerList -ConnectHost $fqdn -Port $port -TlsHostName $tlsHost -TimeoutSeconds $TimeoutSeconds
           EmptyListNote = $note }
    }
    Add-ClientTlsComparison $section @($servers)
    $section
}

#endregion

#region TLS checks: registry settings (SCHANNEL, cipher suite order, .NET Framework)

function Get-TlsRegistrySection {
    # SCHANNEL values, cipher suite order and .NET Framework TLS values of this computer. Values that are not present
    # are not shown, except SendTrustedIssuerList. Writes the three registry exports as .reg files to $BackupPath
    # (the file names of the former regedit exports).
    param([string]$BackupPath)
    $section = New-DiagSection 'registry' 'TLS registry settings'
    $exports = @(
        @{ Path = 'HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\SCHANNEL'; File = "$env:COMPUTERNAME-reg-schannel.txt" }
        @{ Path = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Cryptography'; File = "$env:COMPUTERNAME-reg-Cryptography_registry.txt" }
        @{ Path = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL'; File = "$env:COMPUTERNAME-reg-ciphers_policy_registry.txt" }
    )
    $readErrors = @()
    foreach ($e in $exports) {
        $e.Export = Get-RegistryExport $e.Path
        # a key that does not exist (e.g. no cipher suite policy) gets no file, as with regedit
        if ($e.Export.Exists -and $BackupPath) {
            try { Save-RegistryExport $e.Export (Join-Path $BackupPath $e.File) }
            catch { $section.Notes.Add("$($e.File) could not be written: $($_.Exception.Message)") }
        }
        $readErrors += @($e.Export.Errors | Where-Object { $_ -notmatch ' : key does not exist$' })
    }
    $short = { param([string]$key) $key -replace '^HKEY_LOCAL_MACHINE', 'HKLM' }
    # REG_DWORD 0-9 as the number only, larger values with hex (e.g. 4294967295 (0xffffffff))
    $show  = { param($v) if ($v.Type -eq 'REG_DWORD' -and $v.Data -match '^(\d) ') { $Matches[1] } else { $v.Data } }
    $num   = { param($v) if ($v -and $v.Type -eq 'REG_DWORD' -and $v.Data -match '^(\d+)') { [uint32]$Matches[1] } }

    # SCHANNEL values (without the protocol values, they get their own table)
    $schPath = $exports[0].Path
    $sch = @($exports[0].Export.Values | Where-Object { -not ($_.Name -eq '(Default)' -and $_.Type -eq 'REG_SZ' -and $_.Data -eq '') })
    $rel = { param([string]$key) 'SCHANNEL' + $key.Substring($schPath.Length) }
    $protoPattern = '\\Protocols\\([^\\]+)\\(Client|Server)$'
    $isProto = { param($v) $v.Key -match $protoPattern -and ('Enabled', 'DisabledByDefault' -contains $v.Name) }

    $tbl = New-DiagTable -Title 'SCHANNEL values' -Columns 'Key', 'Value', 'Data'
    $stil = $sch | Where-Object { $_.Key -eq $schPath -and $_.Name -eq 'SendTrustedIssuerList' } | Select-Object -First 1
    if (-not $stil -or (& $num $stil) -eq 0) {
        Add-DiagRow $tbl @('SCHANNEL', 'SendTrustedIssuerList', $(if ($stil) { & $show $stil } else { 'not set' })) -Status 'Warning'
        Add-DiagFinding $section 'Warning' "SendTrustedIssuerList is $(if ($stil) { '0' } else { 'not set' }). This server sends an empty issuer list (CTL) when it asks for a client certificate. Set SendTrustedIssuerList to 1 (REG_DWORD, $(& $short $schPath))."
    } else {
        Add-DiagRow $tbl @('SCHANNEL', 'SendTrustedIssuerList', (& $show $stil))
    }
    # renegotiation values: must not be set
    $renego = 'AllowInsecureRenegoClients', 'AllowInsecureRenegoServers', 'DisableRenegoOnServer', 'DisableRenegoOnClient'
    foreach ($v in $sch) {
        if ($v -eq $stil -or (& $isProto $v)) { continue }
        $bad = $renego -contains $v.Name
        Add-DiagRow $tbl @((& $rel $v.Key), $v.Name, (& $show $v)) -Status $(if ($bad) { 'Error' })
        if ($bad) { Add-DiagFinding $section 'Error' "$($v.Name) is set ($(& $short $v.Key)). Delete this value." }
    }
    $section.Tables.Add($tbl)

    # protocols: one row per protocol that has Enabled or DisabledByDefault set for client or server
    $protoVals = @($sch | Where-Object { & $isProto $_ })
    if ($protoVals.Count) {
        $pt = New-DiagTable -Title 'Protocols' -Columns 'Protocol', 'Client Enabled', 'Client DisabledByDefault', 'Server Enabled', 'Server DisabledByDefault'
        $names = @($protoVals | ForEach-Object { if ($_.Key -match $protoPattern) { $Matches[1] } } | Select-Object -Unique)
        foreach ($p in $names) {
            $cells = @($p); $cellStatus = @($null)
            foreach ($side in 'Client', 'Server') {
                foreach ($n in 'Enabled', 'DisabledByDefault') {
                    $v = $protoVals | Where-Object { $_.Key -eq "$schPath\Protocols\$p\$side" -and $_.Name -eq $n } | Select-Object -First 1
                    $cells += $(if ($v) { & $show $v } else { 'not set' })
                    # TLS 1.2: Enabled = 0 or DisabledByDefault not 0 -> warning
                    $off = $p -eq 'TLS 1.2' -and $v -and $null -ne (& $num $v) -and
                           (($n -eq 'Enabled' -and (& $num $v) -eq 0) -or ($n -eq 'DisabledByDefault' -and (& $num $v) -ne 0))
                    $cellStatus += $(if ($off) { 'Warning' } else { $null })
                    if ($off -and $n -eq 'Enabled') { Add-DiagFinding $section 'Warning' "TLS 1.2 is disabled for $side (SCHANNEL\Protocols\TLS 1.2\$side, Enabled = 0). Set Enabled to 1 or delete the value." }
                    if ($off -and $n -eq 'DisabledByDefault') { Add-DiagFinding $section 'Warning' "TLS 1.2 is disabled by default for $side (SCHANNEL\Protocols\TLS 1.2\$side, DisabledByDefault = $(& $show $v)). Set DisabledByDefault to 0 or delete the value." }
                }
            }
            Add-DiagRow $pt $cells -CellStatus $cellStatus
        }
        $section.Tables.Add($pt)
    }

    # cipher suite order: group policy first, then the local setting
    $cryPath = $exports[1].Path
    $order = $null
    foreach ($src in @(
            @{ Name = 'Group policy'; Export = $exports[2].Export; Key = "$($exports[2].Path)\00010002" }
            @{ Name = 'Local setting'; Export = $exports[1].Export; Key = "$cryPath\Configuration\Local\SSL\00010002" }
            @{ Name = 'Local setting'; Export = $exports[1].Export; Key = "$cryPath\Configuration\Local\Default\00010002" })) {
        $v = $src.Export.Values | Where-Object { $_.Key -eq $src.Key -and $_.Name -eq 'Functions' } | Select-Object -First 1
        # group policy writes one comma-separated string (REG_SZ), the local setting a REG_MULTI_SZ
        $suites = if ($v) { @($v.Data -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
        if ($suites.Count) { $order = $src; $order.Suites = $suites; break }
    }
    if ($order) {
        # expandable; the line tells which order applies: group policy or the local setting
        $ct = New-DiagTable -Columns 'No.', 'Cipher suite'
        $i = 0
        foreach ($c in $order.Suites) { $i++; Add-DiagRow $ct @($i, $c) }
        $cg = New-DiagDetailsGroup 'Cipher suite order'
        Add-DiagDetailsItem $cg "$($order.Name) ($(& $short $order.Key)): $($order.Suites.Count) cipher suite(s)" $ct
        $section.Tables.Add($cg)
    }

    # .NET Framework 4.x TLS values (64-bit and 32-bit)
    $netVals = @()
    foreach ($k in 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') {
        $key = $null
        try { $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k) } catch { $readErrors += "HKEY_LOCAL_MACHINE\$k : $($_.Exception.GetBaseException().Message)" }
        if (-not $key) { continue }
        try {
            foreach ($n in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions') {
                $d = $key.GetValue($n)
                if ($null -eq $d) { continue }
                if ($key.GetValueKind($n) -eq 'DWord') {
                    $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$d), 0)
                    $type = 'REG_DWORD'; $data = "$u (0x$($u.ToString('x8')))"
                } else { $type = "type $($key.GetValueKind($n))"; $data = [string]$d }
                $netVals += [pscustomobject][ordered]@{ Key = "HKEY_LOCAL_MACHINE\$k"; Name = $n; Type = $type; Data = $data }
            }
        } finally { $key.Dispose() }
    }
    if ($netVals.Count) {
        $nt = New-DiagTable -Title '.NET Framework' -Columns 'Key', 'Value', 'Data'
        foreach ($v in $netVals) { Add-DiagRow $nt @((& $short $v.Key), $v.Name, (& $show $v)) }
        $section.Tables.Add($nt)
    }

    foreach ($err in $readErrors) { $section.Notes.Add("Not readable: $err") }
    foreach ($e in $exports) {
        if ($e.Export.Exists) { Add-DiagDetails $section "Registry export: $($e.Path)" -Text ($e.Export.Lines -join "`r`n") }
    }
    $section.Data = [pscustomobject][ordered]@{
        CipherSuiteOrderKey = $(if ($order) { $order.Key } else { $null })
        CipherSuiteOrder    = $(if ($order) { $order.Suites } else { @() })
        RegistryValues      = @(@($exports | ForEach-Object { $_.Export.Values }) + $netVals)
        ReadErrors          = $readErrors
    }
    if (-not @($section.Findings | Where-Object { $_.Severity -in 'Error', 'Warning' }).Count) {
        Add-DiagFinding $section 'Success' 'No registry setting needs a change.'
    }
    $section
}

function Invoke-TlsDiagnosticsReport {
    # builds and saves the TLS/SSL diagnostics report; returns the folder.
    # IsProxy: WAP sections; IsPrimary (AD FS): farm section (2016 and later); the registry section on every server.
    # The registry exports (.reg files) are written to $Path.
    param([string]$Path, [bool]$IsProxy, [bool]$IsPrimary, [version]$OsVersion = [Environment]::OSVersion.Version)
    # full path for the .reg files (written with .NET, see Save-DiagReport)
    $Path = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $role = if ($IsProxy) { 'Web Application Proxy' } elseif ($IsPrimary) { 'AD FS (primary node)' } else { 'AD FS (secondary node or role not known)' }
    $report = New-DiagReport -Title "TLS/SSL Diagnostics - $env:COMPUTERNAME" -Role $role
    if ($IsProxy) {
        $report.Sections.Add((Get-WapClientTlsSection))
    } else {
        if ($IsPrimary -and $OsVersion -ge [version]'10.0.14393') { $report.Sections.Add((Get-FarmClientTlsSection)) }
        else {
            $s = New-DiagSection 'ctl-farm' 'Client certificate issuer list (CTL) - AD FS farm nodes'
            Add-DiagFinding $s 'Skipped' 'This check runs on the primary node of AD FS 2016 or later, with the AD FS service running.'
            $report.Sections.Add($s)
        }
    }
    $report.Sections.Add((Get-TlsRegistrySection -BackupPath $Path))
    Save-DiagReport -Report $report -Path $Path
}
#endregion
#endregion

Function Get-ServiceState {
    # service status as text (Running, Stopped, StartPending, ...); NotFound if the service does not exist
    param([string]$Name)
    $svc = New-Object System.ServiceProcess.ServiceController($Name)
    # get_Status() instead of .Status: PowerShell turns an exception in a property getter into $null, a method call throws
    try { return [string]$svc.get_Status() }
    catch { return 'NotFound' }
    finally { $svc.Dispose() }
}

Function Get-ServiceStartType {
    # start type as text (Automatic, Manual, Disabled, ...); "unknown" if it cannot be read
    param([string]$Name)
    $svc = New-Object System.ServiceProcess.ServiceController($Name)
    # get_StartType() for the same reason as get_Status() in Get-ServiceState
    try { return [string]$svc.get_StartType() }
    catch { return 'unknown' }
    finally { $svc.Dispose() }
}

Function Get-ADFSConfig {

    Push-Location $TraceDir
    if ($isproxy) {
        # The service state is information only: with a valid proxy trust the proxy cmdlets read the configuration
        # from the AD FS backend, so they can return data even with the local services stopped. All cmdlets always run.
        $adfsState = Get-ServiceState -Name 'adfssrv'
        $adfsStateText = if ($adfsState -eq 'NotFound') { 'not installed' } else { $adfsState }
        $statusText = "AD FS service (adfssrv): $adfsStateText"
        if ($adfsState -ne 'Running') {
            Write-Host "The AD FS service (adfssrv) is $adfsStateText. The proxy does not work without it." -ForegroundColor Yellow
        }

        # application publishing runs in its own service (appproxysvc)
        $wapState = Get-ServiceState -Name 'appproxysvc'
        $wapStateText = if ($wapState -eq 'NotFound') { 'not installed' } else { $wapState }
        $statusText += "`r`nWeb Application Proxy service (appproxysvc): $wapStateText"
        if ($wapState -ne 'Running') {
            Write-Host "The Web Application Proxy service (appproxysvc) is $wapStateText. Client devices cannot access published web applications." -ForegroundColor Yellow
        }
        # appproxyctrl retrieves the configuration from AD FS and configures HTTP.sys for appproxysvc.
        # appproxysvc starts it when needed, so "Stopped" alone is not a fault; "Disabled" is.
        $ctrlState = Get-ServiceState -Name 'appproxyctrl'
        if ($ctrlState -eq 'NotFound') {
            $statusText += "`r`nWeb Application Proxy Controller service (appproxyctrl): not installed"
        } else {
            $ctrlStartType = Get-ServiceStartType -Name 'appproxyctrl'
            $statusText += "`r`nWeb Application Proxy Controller service (appproxyctrl): $ctrlState, start type $ctrlStartType"
            if ($ctrlStartType -eq 'Disabled') {
                Write-Host "The Web Application Proxy Controller service (appproxyctrl) is disabled. Client devices cannot access published web applications." -ForegroundColor Yellow
            }
        }
        $proxyCmdlets = @(
            'Get-WebApplicationProxyApplication'
            'Get-WebApplicationProxyAvailableADFSRelyingParty'
            'Get-WebApplicationProxyConfiguration'
            'Get-WebApplicationProxyHealth'
            'Get-WebApplicationProxySslCertificate'
        )
        $statusText | Out-File "ADFS-ServiceStatus.txt"

        # one call per cmdlet; an error goes into the cmdlet's file instead of the console
        $failedCmdlets = @()
        foreach ($cmd in $proxyCmdlets) {
            try {
                & $cmd -ErrorAction Stop | format-list * | Out-File "$cmd.txt"
            } catch {
                "Error: $cmd failed.`r`n$($_.Exception.Message)" | Out-File "$cmd.txt"
                $failedCmdlets += $cmd
            }
        }
        if ($failedCmdlets.Count -gt 0) {
            Write-Host "$($failedCmdlets.Count) proxy configuration cmdlet(s) failed: $($failedCmdlets -join ', '). The error is written to the file of each cmdlet." -ForegroundColor Yellow
        }

        # appended to the configuration file written by the loop
        Test-HTTP2Disablement | Out-File "Get-WebApplicationProxyConfiguration.txt" -Append
        # TLS/SSL diagnostics report (TLS-Diagnostics folder) before the time skew check: the time skew request opens a
        # TLS session to the AD FS backend, and a resumed session would hide the client certificate request of the CTL check
        try { [void](Invoke-TlsDiagnosticsReport -Path $TraceDir -IsProxy $true) }
        catch { Write-Host "The TLS/SSL diagnostics report could not be created: $($_.Exception.Message)" -ForegroundColor Yellow }
        # time skew compared with the AD FS backend; an unexpected error goes into the file
        try { Test-WapAdfsTimeSkew | Out-File "Get-WebApplicationProxyAdfsTimeSkew.txt" }
        catch { "Error: Test-WapAdfsTimeSkew failed.`r`n$($_.Exception.Message)" | Out-File "Get-WebApplicationProxyAdfsTimeSkew.txt" }
        copy-item -path "$env:windir\ADFS\Config\Microsoft.IdentityServer.ProxyService.exe.config" -Destination $TraceDir
    }
    else {
        # The AD FS cmdlets need the running service. All of them except Get-AdfsSyncProperties are primary-only,
        # so they are skipped through $isPrimary. Get-AdfsSslCertificate (http.sys), Get-ServiceAccountDetails (SCM/LDAP),
        # Get-ADFSAzureMfaAdapterConfig (config DB) and the config file copy run regardless of the service state.
        $svcState = Get-ServiceState -Name 'adfssrv'
        $stateText = if ($svcState -eq 'NotFound') { 'not installed' } else { $svcState }
        $syncProperties = $null
        $roleText = $null
        if ($svcState -eq 'Running') {
            # role of this node, queried once (WID farms: farm configuration is read on the primary node only)
            try {
                $syncProperties = Get-AdfsSyncProperties -ErrorAction Stop
                $roleText = $syncProperties.Role
            } catch {
                $roleText = "unknown. Get-AdfsSyncProperties failed: $($_.Exception.Message)"
            }
        } else {
            $roleText = "unknown. Get-AdfsSyncProperties needs the running AD FS service."
            Write-Host "The AD FS service is $stateText. Configuration cmdlets that need the service are skipped." -ForegroundColor Yellow
        }
        $isPrimary = $null -ne $syncProperties -and $syncProperties.Role -eq 'PrimaryComputer'

        $statusText = "AD FS service (adfssrv): $stateText`r`nNode role: $roleText"
        if ($null -eq $syncProperties) {
            if ($svcState -eq 'Running') { $statusText += "`r`nThe AD FS configuration cmdlets were not run." }
            else { $statusText += "`r`nThe AD FS configuration and device registration cmdlets were not run." }
        }
        $statusText | Out-File "ADFS-ServiceStatus.txt"

        # AD FS configuration cmdlets, one file "<Cmdlet>.txt" each.
        # MinVersion: first Windows version with the cmdlet (6.3.9600 = 2012 R2, 10.0.14393 = 2016, 10.0.17763 = 2019).
        # PrimaryOnly: farm configuration, read on the primary node only. These need the running service; with the service
        # not running $isPrimary is $false, so they are skipped. PrimaryOnly = $false runs on every node and regardless of the service.
        $adfsConfigCmdlets = @(
            @{ Cmdlet = 'Get-AdfsAttributeStore';                       MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsCertificate';                          MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsClaimDescription';                     MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsClaimsProviderTrust';                  MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsEndpoint';                             MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsProperties';                           MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsRelyingPartyTrust';                    MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsSslCertificate';                       MinVersion = '6.3.9600';   PrimaryOnly = $false }  # http.sys, no service needed
            @{ Cmdlet = 'Get-AdfsAdditionalAuthenticationRule';         MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsAuthenticationProvider';               MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsAuthenticationProviderWebContent';     MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsClient';                               MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsGlobalAuthenticationPolicy';           MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsGlobalWebContent';                     MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsNonClaimsAwareRelyingPartyTrust';      MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsRelyingPartyWebContent';               MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsWebApplicationProxyRelyingPartyTrust'; MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsWebConfig';                            MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsWebTheme';                             MinVersion = '6.3.9600';   PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsAccessControlPolicy';                  MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsApplicationGroup';                     MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsApplicationPermission';                MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsCertificateAuthority';                 MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsClaimsProviderTrustsGroup';            MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsFarmInformation';                      MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsLocalClaimsProviderTrust';             MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsNativeClientApplication';              MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsRegistrationHosts';                    MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsRelyingPartyTrustsGroup';              MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsScopeDescription';                     MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsServerApplication';                    MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsTrustedFederationPartner';             MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsWebApiApplication';                    MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsRelyingPartyWebTheme';                 MinVersion = '10.0.14393'; PrimaryOnly = $true  }
            @{ Cmdlet = 'Get-AdfsDirectoryProperties';                  MinVersion = '10.0.17763'; PrimaryOnly = $true  }
        )

        # one call per cmdlet; an error goes into the cmdlet's file instead of the console
        $failedCmdlets = @()
        foreach ($c in $adfsConfigCmdlets) {
            if ($WinVer -lt [Version]$c.MinVersion) { continue }
            if ($c.PrimaryOnly -and -not $isPrimary) { continue }
            $file = "$($c.Cmdlet).txt"
            try {
                & $c.Cmdlet -ErrorAction Stop | format-list * | Out-File $file
            } catch {
                "Error: $($c.Cmdlet) failed.`r`n$($_.Exception.Message)" | Out-File $file
                $failedCmdlets += $c.Cmdlet
            }
        }
        if ($failedCmdlets.Count -gt 0) {
            Write-Host "$($failedCmdlets.Count) AD FS configuration cmdlet(s) failed: $($failedCmdlets -join ', '). The error is written to the file of each cmdlet." -ForegroundColor Yellow
        }

        # calls that do not fit the table (other output format or file, script functions)
        if ($isPrimary) {
            # appended to the properties file written by the loop
            Test-WiaSupportedUserAgents | format-list * | Out-file "Get-AdfsProperties.txt" -Append
        }
        # TLS/SSL diagnostics report (TLS-Diagnostics folder) on every node: TLS registry settings and the three .reg exports;
        # on the primary node of AD FS 2016 and later also the issuer list (CTL) of all farm nodes (Get-AdfsFarmInformation)
        try { [void](Invoke-TlsDiagnosticsReport -Path $TraceDir -IsPrimary $isPrimary -OsVersion $WinVer) }
        catch { Write-Host "The TLS/SSL diagnostics report could not be created: $($_.Exception.Message)" -ForegroundColor Yellow }
        if ($null -ne $syncProperties) { $syncProperties | format-list * | Out-file "Get-AdfsSyncProperties.txt" }
        Get-ServiceAccountDetails | format-list * | Out-file "Get-ServiceAccountDetails.txt"

        copy-item -path "$env:windir\ADFS\Microsoft.IdentityServer.ServiceHost.Exe.Config" -Destination $TraceDir
        Get-DRSConfig -ServiceRunning ($svcState -eq 'Running') -StateText $stateText
        if ($WinVer -ge [Version]"10.0.14393") {
            Get-ADFSAzureMfaAdapterConfig |format-list | Out-file "Get-ADFSAzureMfaAdapterconfig.txt"
        }
        ##coming soon: WHFB Cert Trust Information
    }
    Pop-Location
}

Function Complete-Collection {
    $date = get-date -Format yyyy-MM-dd_HH-mm
    $computername = (Get-Childitem env:computername).value
    $zip = $computername + "_ADFS_traces_"+$date
    $datafile = "$(Join-Path -Path $path -ChildPath $zip).zip"
    Stop-Transcript |Out-Null
    Write-host "Creating Archive File" -ForegroundColor Green

    $zipCreated = $false
    try {
        [System.IO.Compression.ZipFile]::CreateFromDirectory($TraceDir, $datafile)
        $zipCreated = Test-Path -Path $datafile -PathType Leaf
    }
    catch {
        Write-host "Creating the archive failed: $($_.Exception.Message)" -ForegroundColor Red
    }

    # Remove the temporary folder only if the archive really exists; otherwise keep the collected data
    if ($zipCreated) {
        Write-host "Archive File created in $datafile" -ForegroundColor Green
        Write-host "Removing Temporary Files" -ForegroundColor Green
        Remove-Item -Path $TraceDir -Force -Recurse | Out-Null
    }
    else {
        Write-host "The Archive could not be created. Keeping Temporary Folder $TraceDir" -ForegroundColor Yellow
    }
}

Function Get-DRSConfig {
    # called from Get-ADFSConfig (ADFS 2012 R2 and later, current location = $TraceDir)
    # both DRS cmdlets need the running AD FS service; the DRS object lookup in AD below does not
    param([bool]$ServiceRunning, [string]$StateText)
		if ($ServiceRunning) {
			# errors go into the file, same as in the cmdlet loop of Get-ADFSConfig
			try { Get-AdfsDeviceRegistrationUpnSuffix -ErrorAction Stop | format-list * | Out-file "Get-AdfsDeviceRegistrationUpnSuffix.txt" }
			catch { "Error: Get-AdfsDeviceRegistrationUpnSuffix failed.`r`n$($_.Exception.Message)" | Out-file "Get-AdfsDeviceRegistrationUpnSuffix.txt" }
			try { Get-AdfsDeviceRegistration -ErrorAction Stop | Out-file "Get-AdfsDeviceRegistration.txt" }
			catch { "Error: Get-AdfsDeviceRegistration failed.`r`n$($_.Exception.Message)`r`n" | Out-file "Get-AdfsDeviceRegistration.txt" }
		} else {
			"Get-AdfsDeviceRegistration skipped: the AD FS service is $StateText.`r`n" | Out-file "Get-AdfsDeviceRegistration.txt"
		}

            # Locate the computer's AD domain and a DC via .NET (DC locator) instead of WMI
            $conn = $null
            try {
                $adDomain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
                $conn     = $adDomain.FindDomainController().Name
            } catch {
                "DRS Service Object search skipped: computer is not domain-joined or no domain controller could be located. Details: " + $_.Exception.Message | Out-File Get-AdfsDeviceRegistration.txt -Append
            }

          if ($conn) {
            $dse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$conn/RootDSE")
            $basednq = "CN=DeviceRegistrationService,CN=Device Registration Services,CN=Device Registration Configuration,CN=Services," +$dse.configurationNamingContext
            $filter= "(objectClass=*)"
            [string]$att = "*"
            $re= Invoke-LdapQuery -filter $filter -att $att -conn $conn -basedn $basednq
            if($re.GetType().Name -eq 'SearchResponse') {
             $DScloudissuerpubliccert = new-object System.Security.Cryptography.X509Certificates.X509Certificate2
              $DSissuerpubliccert = new-object System.Security.Cryptography.X509Certificates.X509Certificate2
              try{$DScloudissuerpubliccert.Import($re.Entries.Attributes.'msds-cloudissuerpubliccertificates'.GetValues('byte[]')[0])}catch{}
              try{$DSissuerpubliccert.Import($re.Entries.Attributes.'msds-issuerpubliccertificates'.GetValues('byte[]')[0]) }catch{}

              "DRS Cloud Issuer Certificate`nThumbprint:"+ $DScloudissuerpubliccert.Thumbprint + "`nIssuer:" +$DScloudissuerpubliccert.Issuer |Out-File Get-AdfsDeviceRegistration.txt -Append
              "`nDRS Onprem Issuer Certificate`nThumbprint:"+ $DSissuerpubliccert.Thumbprint + "`nIssuer:" +$DSissuerpubliccert.Issuer |Out-File Get-AdfsDeviceRegistration.txt -Append
		    }
            else { "DRS Service Object search failed: "+$re.Message |Out-File Get-AdfsDeviceRegistration.txt -Append }
          }
}

function Get-NetFxVersion {
    $fx=[PSCustomObject]@{};
    #read the release number with the .NET registry API (missing key or value --> $null)
    $release = Get-RegistryValue -SubKey 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name 'Release'
    $fx| Add-Member -MemberType NoteProperty -Name 'Release' -Value $release
    if ($null -eq $release) { return $fx }

    foreach ($fxver in ($fxversions.GetEnumerator() | Sort-Object -Property Value )) {
        if ($fx.Release -eq $fxver.Value) {
            $fx | Add-Member -MemberType NoteProperty -Name 'Version' -Value ($fxver.Key.ToString())
        }
    }
    if (-not $fx.Version) {
        $fx | Add-Member -MemberType NoteProperty -Name 'Version' -Value '(unknown release, not in the list)'
    }

    #lowest supported release: 4.6.2 (394802) until its end of support on 2027-01-12 (PT), then 4.7 (460798)
    if ((Get-Date).ToUniversalTime() -ge [datetime]::Parse('2027-01-13T07:00:00Z', [CultureInfo]::InvariantCulture).ToUniversalTime()) {
        $minRelease = 460798; $minName = '4.7'
    } else {
        $minRelease = 394802; $minName = '4.6.2'
    }
    if ($fx.Release -lt $minRelease) {
        $fx | Add-Member -MemberType NoteProperty -Name 'Lifecyclestate' -Value "no longer supported. Please Update to at minimum .Net $minName"
    }
    else { $fx | Add-Member -MemberType NoteProperty -Name 'Lifecyclestate' -Value 'supported' }
  return $fx
}

function Test-NetFxConfig {
    $nfx = [PSCustomObject]@{}
    $cSP = [Net.ServicePointManager]::SecurityProtocol
    $SUSC= switch (Get-RegistryValue -SubKey 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319' -Name 'SchUseStrongCrypto')
    {   $null {"not configured"} 0 {" explicitly disabled by registry value (0)"} 1 {"explicitly enabled by registry"}  }
    $SDTV= switch (Get-RegistryValue -SubKey 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319' -Name 'SystemDefaultTlsVersions')
    {   $null {"not configured"} 0 {" explicitly disabled by registry value (0)"} 1 {"explicitly enabled by registry"}  }

    $fxr = Get-NetFxVersion

    if ($null -eq $fxr.Release) {
        $nfx | Add-Member -MemberType NoteProperty -Name '.Net-Release' -Value "Could not read the .NET Framework 4.x release from the registry."
    } else {
        $nfx | Add-Member -MemberType NoteProperty -Name '.Net-Release' -Value ([String]::Format([CultureInfo]::InvariantCulture, "{0} {1} is {2}.", $fxr.Release,$fxr.Version,$fxr.Lifecyclestate))
    }
    if (($cSP -split ', ' ) -contains 'TLS12' -or ($cSP -split ', ' ) -contains 'SystemDefault') {
        $nfx | Add-Member -MemberType NoteProperty -Name 'ServicePoint' -Value ("SSL/TLS Protocols available: " + $cSP)
        $nfx | Add-Member -MemberType NoteProperty -Name 'Information' -Value ("The Script detected that StrongCrypto is enabled`neither by default (2019 or higher) or by Registry")
        $nfx | Add-Member -MemberType NoteProperty -Name 'SchUseStrongCrypto' -Value $SUSC
        $nfx | Add-Member -MemberType NoteProperty -Name 'SystemDefaultTlsVersions' -Value $SDTV
    }
    else {
        $nfx | Add-Member -MemberType NoteProperty -Name 'ServicePoint' -Value ("SSL/TLS Protocols available: " + $cSP)
        $nfx | Add-Member -MemberType NoteProperty -Name 'Critical' -Value ("Current Configuration implies TLS1.2 is NOT enabled for .Net Framework`n")
        $nfx | Add-Member -MemberType NoteProperty -Name 'SchUseStrongCrypto' -Value $SUSC
        $nfx | Add-Member -MemberType NoteProperty -Name 'SystemDefaultTlsVersions' -Value $SDTV
    }
  return $nfx
}

function Get-NetframeworkInstalledUpdates {
    $updates = New-Object -ComObject "Microsoft.Update.Session"
    $searcher = $updates.CreateUpdateSearcher()
    $historyCount = $searcher.GetTotalHistoryCount()
    #Queryhistory will fail if HistoryCount returned is 0 so check this before calling QueryHistory to avoid errors in case there is no update history at all on the system
    $updateHistory = if ($historyCount -gt 0 ) { $searcher.QueryHistory(0,$historyCount ) }

    # This will return a list of all updates installed over the existence of this system including Defender, Malicious Software Removal Tool etc..
    # We only care about Framework Cumulative Updates here (the last 5x) that got successfully installed
    try {
        $updatelist =  ($updateHistory | Where-Object { ($_.Title.Contains('Cumulative Update for .NET Framework')) -and $_.ResultCode -eq 2})[0..4] |
        Select-Object -Property @{Name='Installation time'; Expression={$_.Date}},
        @{Name='Title (KB)'; Expression={$_.Title}},
        @{Name='KB Number'; Expression={
                                    [regex]::replace($_.Title, '.*\(KB(\d+)\).*', 'KB$1')
                                    } },
        @{Name='Support Url'; Expression={
                                    [regex]::replace($_.Title, '.*\(KB(\d+)\).*', 'https://support.microsoft.com/help/$1')
                                    } }|
        Sort-Object -Property 'Title (KB)' -Unique |
        Sort-Object -Property 'Installation time' -Descending
    } catch {}

    if ($null -eq $updatelist) {
        $htmlTable = "<p><b>Windows Update history returned no results.</b><br>.NET Framework Updates may not have been installed to date.</p>"
        
    } else {
        $htmlTable = $updatelist | convertto-html -Property 'Installation time','KB Number', 'Title (KB)', 'Support Url' -Fragment
    }
    return $htmlTable
}

function Get-InstalledWindowsUpdates {
    #we use get-hotfix to get the classic output of installed updates it will not return optional updates though
    $htmlTable = get-hotfix | 
    Sort-Object -Descending InstalledOn | 
    select-object @{Name='Support Url'; Expression={$_.Caption}}, 
    @{Name='Update type'; Expression={$_.Description}}, 
    @{Name='KB Number'; Expression={$_.HotFixId}},
    @{Name='Installation time'; Expression={$_.InstalledOn}},
    InstalledBy | 
    convertto-html -Property 'Installation time','Update type','KB Number',InstalledBy,'Support Url' -Fragment

    return $htmlTable
}

function Get-WindowsUpdateHTMLReport {
$htmlTemplate = @"
    <html>
        <head>
        <style>
            body {
                font-family: "Segoe UI", Arial, sans-serif;
                font-size: 10pt;
                background-color: #fafafa;
                color: #333;
                margin: 20px;
            }

            table {
                border-collapse: separate;
                border-spacing: 0;
                width: 100%;
                background-color: #fff;
                border-radius: 8px;
                box-shadow: 0 2px 8px rgba(0, 0, 0, 0.1);
                overflow: hidden;
            }

            th {
                background-color: #4f6ef7;
                color: #fff;
                text-align: left;
                padding: 10px;
                font-weight: 600;
                border-right: 1px solid #3e57cc;
            }

            td {
                background-color: #f9f9f9;
                padding: 8px 10px;
                border: 1px solid #e0e0e0;
            }

            tr:hover td {
                background-color: #eef3ff;
            }

            th:first-child, td:first-child {
                border-left: none;
            }

            th:last-child, td:last-child {
                border-right: none;
            }    
</style>
</head>
<body>
<h2>Hotfix Information for: $env:COMPUTERNAME</h2>
    $(Get-InstalledWindowsUpdates)
<h2>.Net Framework Cumulative Updates - History (last 5)</h2>
    $(Get-NetframeworkInstalledUpdates)
</body>
</html>
"@

return $htmlTemplate
}
#endregion
##########################################################################
#region Execution

# PowerShell ISE is not supported (no [Console]::ReadKey, deprecated host). VS Code and the PowerShell console are supported.
if ($Host.Name -eq 'Windows PowerShell ISE Host' -or $null -ne $psISE) {
    Write-Host "PowerShell ISE is not supported. Please run this script from an elevated PowerShell console (powershell.exe) or from VS Code." -ForegroundColor Red
    exit 1
}

# Windows Server 2012 (AD FS 2012, AD FS proxy 2012) is not supported; lowest version is 2012 R2 (6.3.9600)
if ($WinVer -lt [Version]"6.3.9600") {
    Write-Host "Windows Server 2012 and older are not supported. The script supports AD FS and Web Application Proxy on Windows Server 2012 R2 to 2025." -ForegroundColor Red
    exit 1
}

# Write all Out-File output as UTF-8 (Windows PowerShell 5.1 defaults to UTF-16: twice the size, awkward for tools).
# Script-scoped: does not change the defaults of the calling PowerShell session.
$PSDefaultParameterValues = @{ 'Out-File:Encoding' = 'utf8' }

# EULA check - verify acceptance before proceeding
if ($AcceptEula) {
    Set-EULAAccepted -Accepted $true
}
elseif (!(Test-EULAAccepted)) {
    $eulaResult = Show-EULADialog
    if ($eulaResult -eq "Accept") {
        Set-EULAAccepted -Accepted $true
    } else {
        Exit-Script -Message "EULA declined. Exiting." -Code 0
    }
}

if ((Test-IsAdmin) -AND (Test-IsServerOS)){
Write-host "`n`n`n`n`n`n`nEULA accepted. Resuming execution" -ForegroundColor Green
$isProxy = Test-IsWAPInstalled
if (-not $isProxy -and -not (Test-IsADFSInstalled)) {
    Exit-Script -Message "Neither the AD FS nor the Web Application Proxy role is installed on this server. Nothing to collect." -Code 1
}
if ([string]::IsNullOrEmpty($Path)) {
    $RunProp = Show-RunDialog
    $Path = $RunProp.Path.ToString()
    $TraceEnabled = $RunProp.TraceEnabled
    $NetTraceEnabled = $RunProp.NetTraceEnabled
    $ConfigOnly = $RunProp.ConfigOnly
    $PerfCounter = $RunProp.PerfCounter
    $LdapTraceEnabled= $RunProp.LdapTraceEnabled
    $WAPTraceEnabled= $RunProp.WAPTraceEnabled
}
else {
    if($Tracing.IsPresent -eq $false){ $TraceEnabled=$false;$NetTraceEnabled=$false;$PerfCounter=$false;$LdapTraceEnabled=$false;$ConfigOnly=$true;$WAPTraceEnabled=$false }
    else {
        $TraceEnabled=$true;
        $ConfigOnly=$false;
        $LdapTraceEnabled=$false
        $WAPTraceEnabled=$false
        $PerfCounter=$false
        if($NetworkTracing.IsPresent -eq $true){ $NetTraceEnabled=$true } else { $NetTraceEnabled=$false }
        if($PerfTracing.IsPresent -eq $true) { $PerfCounter=$true } 
        if(($LDAPTracing.IsPresent -eq $true) -and (!$isproxy)) {  $LdapTraceEnabled=$true }  
        if(($WAPTracing.IsPresent -eq $true) -and ($isproxy))  { $WAPTraceEnabled=$true } 
    }
}

if(Test-Path -Path $Path) { Write-host "Destinationfolder: '$($Path)' already exists. Starting Data Collection..." -ForegroundColor DarkCyan }
else {
    Write-host "Destinationfolder: '$($Path)' does not exist. Creating Folder" -ForegroundColor DarkCyan
    New-Item -ItemType directory -Path $Path -Force | Out-Null
 }
$FEL=$Global:FormatEnumerationLimit  ##secure current EnumLimit.Script should revert to this value at the end of execution
$Global:FormatEnumerationLimit=-1

# unique temporary folder per run: never reuses stale data from an aborted run and never deletes a folder of the user
$TraceDir = Join-Path -Path $Path -ChildPath ("temporary_" + (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'))
# Save execution output to file
Write-host "Creating Temporary Folder" -ForegroundColor DarkCyan
New-Item -ItemType directory -Path $TraceDir -Force | Out-Null
if($PSVersionTable.PSVersion -le [Version]'4.0') { Start-Transcript -Path "$TraceDir\transcript_output.txt" -Append |out-null} else { Start-Transcript -Path "$TraceDir\transcript_output.txt" -Append -IncludeInvocationHeader |out-null}
Write-Host "Script version             : "  -ForegroundColor DarkCyan -NoNewline; Write-Host "$($scriptversion)" -ForegroundColor Yellow;
Write-Host "Debug logs will be saved in: "  -ForegroundColor DarkCyan -NoNewline; Write-Host "$($Path)" -ForegroundColor Yellow;
Write-Host "Options selected:  TracingEnabled:"$TraceEnabled "NetworkTrace:" $NetTraceEnabled " ConfigOnly:" $ConfigOnly " PerfCounter:" $PerfCounter " LDAPTrace:" $LdapTraceEnabled "WAPTrace:" $WAPTraceEnabled -ForegroundColor DarkCyan

Write-Progress -Activity "Preparation" -Status 'Setup Data Directory' -percentcomplete 5

if ($TraceEnabled) {
Wait-UserKeyPress "`nData Collection is ready to start.`nPrepare other computers to start collecting data.`n`nWhen ready, press CTRL+Y to start the collection...`n"
}

Write-Host "Tracing started. Current UTC time: "-ForegroundColor DarkCyan -NoNewline; Write-Host "$([DateTime]::UtcNow)" -ForegroundColor Yellow
Write-Host "Timezone: " -ForegroundColor DarkCyan -NoNewline; Write-Host "$([System.TimeZoneInfo]::Local.DisplayName)" -ForegroundColor Yellow

Write-Progress -Activity "Gathering Configuration Data" -Status 'Getting ADFS Configuration' -percentcomplete 7
    Get-ADFSConfig
    # Runtime tracing only: clear the DNS client cache so the cache export at the end shows only lookups made during the repro.
    # In configuration-only mode the existing cache is kept and exported unchanged (useful for post-mortem analysis).
    if ($TraceEnabled) { Clear-DnsClientCache }


Write-Progress -Activity "Enable Logging" -Status 'Eventlogs' -percentcomplete 15
$starttime = (get-date)

# Everything that changes the system runs inside try; the finally block ALWAYS stops/restores it again,
# also when an error occurs or the user presses Ctrl+C. (A killed process or a closed console window cannot be caught.)
try {
    Write-host "Configuring Event Logging" -ForegroundColor DarkCyan
    if ($isproxy) 	{ Enable-DebugEventLog $WAPDebugEvents  }
    else 			{ Enable-DebugEventLog $ADFSDebugEvents }

    Write-Progress -Activity "Enable Logging" -Status 'Netlogon Debug Logging' -percentcomplete 30
    Enable-NetlogonDebug

    Write-Progress -Activity "Enable Logging" -Status 'Additional ETL Logging' -percentcomplete 40
    Start-EtwTrace
    Start-NetworkTrace
    Start-PerfCounterTrace
    Start-LdapTrace
    Start-WapTrace

    if($TraceEnabled) {
        Write-Progress -Activity "Ready for Repro" -Status 'Waiting for Repro' -percentcomplete 50
        Wait-UserKeyPress "Data Collection is currently running`nProceed reproducing the problem now or `n`nPress CTRL+Y to stop the collection...`n"
    }
}
finally {
    # each step on its own: one failing step must not prevent the others
    $cleanupSteps = [ordered]@{
        'Restore event logs'      = { if ($isproxy) { Disable-DebugEventLog $WAPDebugEvents } else { Disable-DebugEventLog $ADFSDebugEvents } }
        'Stop ETW traces'         = { Stop-EtwTrace }
        'Stop network trace'      = { Stop-NetworkTrace }
        'Stop performance trace'  = { Stop-PerfCounterTrace }
        'Restore Netlogon logging'= { Disable-NetlogonDebug }
        'Stop LDAP trace'         = { Stop-LdapTrace }
        'Stop WAP trace'          = { Stop-WapTrace }
    }
    Write-Progress -Activity "Collecting" -Status 'Stop tracing and restore settings' -percentcomplete 55
    foreach ($step in $cleanupSteps.GetEnumerator()) {
        try { & $step.Value }
        catch { Write-Host "Cleanup step '$($step.Key)' failed: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
}

Write-Progress -Activity "Collecting" -Status 'Getting otherlogs' -percentcomplete 70
Get-AdditionalDiagnostics

Write-Host "Tracing ended. Current UTC time: " -ForegroundColor DarkCyan -NoNewline; Write-host "$([DateTime]::UtcNow)" -ForegroundColor Yellow
Write-Progress -Activity "Collecting" -Status 'Exporting Eventlogs' -percentcomplete 85
[int]$endtimeinmsec= (New-TimeSpan -start $starttime -end (get-date).AddMinutes(5)).TotalMilliseconds

if ($isproxy) 	{ Export-EventLogs $WAPExportEvents $endtimeinmsec }
else 			{ Export-EventLogs $ADFSExportEvents $endtimeinmsec }
$Global:FormatEnumerationLimit=$FEL
Write-Progress -Activity "Saving" -Status 'Compressing Files - This may take some moments to complete' -percentcomplete 95
Write-host "Almost done. We are compressing all Files. Please wait" -ForegroundColor Green
Complete-Collection

}
else {
$refuseMsg = @()
if (-not (Test-IsAdmin))    { $refuseMsg += "You do not have Administrator rights! Please re-run this script as an Administrator!" }
if (-not (Test-IsServerOS)) { $refuseMsg += "This script must be run on a Windows Server OS!" }
# clean end: nothing else would run after this point; exit code 1 tells callers/automation that the script refused to run
Exit-Script -Message $refuseMsg -Code 1
}
#endregion