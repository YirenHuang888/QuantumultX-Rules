#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Start', 'Stop', 'Toggle', 'Status')]
    [string]$Action = 'Status',
    [string]$TunInterface = 'Mihomo',
    [ValidateRange(1, 65535)]
    [int]$ProxyPort = 7897,
    [switch]$Interactive
)

$ErrorActionPreference = 'Stop'

function Wait-TetheringOperation($Operation) {
    $task = $asTask.MakeGenericMethod($operationResult).Invoke($null, @($Operation))
    if (-not $task.Wait(15000)) {
        throw 'Windows hotspot operation timed out.'
    }
    $result = $task.Result
    if ($result.Status -ne 'Success') {
        throw "Windows hotspot: $($result.Status). $($result.AdditionalErrorMessage)"
    }
}

function Test-ClashConnection {
    $ok = $true
    foreach ($probe in @(
        @{ Label = 'Domestic'; Url = 'https://www.baidu.com/' },
        @{ Label = 'Overseas'; Url = 'https://www.google.com/generate_204' }
    )) {
        $proxy = & curl.exe --silent --max-time 5 --proxy "http://127.0.0.1:$ProxyPort" --output NUL --write-out '%{http_code}' $probe.Url
        $tun = & curl.exe --silent --max-time 5 --noproxy '*' --output NUL --write-out '%{http_code}' $probe.Url
        Write-Host "$($probe.Label): Clash proxy HTTP $proxy; TUN HTTP $tun"
        if ($proxy -notmatch '^[23][0-9]{2}$' -or $tun -notmatch '^[23][0-9]{2}$') { $ok = $false }
    }
    return $ok
}

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $networkInfo = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
    $tethering = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $operationResult = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.IsGenericMethodDefinition -and
        $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    } | Select-Object -First 1

    $adapter = Get-NetAdapter -Name $TunInterface -ErrorAction SilentlyContinue | Where-Object Status -eq Up | Select-Object -First 1
    $tunProfile = if ($adapter) {
        $networkInfo::GetConnectionProfiles() | Where-Object {
            $_.NetworkAdapter -and $_.NetworkAdapter.NetworkAdapterId -eq $adapter.InterfaceGuid
        } | Select-Object -First 1
    }
    $profile = if ($tunProfile) { $tunProfile } else { $networkInfo::GetInternetConnectionProfile() }
    if (-not $profile) { throw 'No active connection profile found.' }

    $manager = $tethering::CreateFromConnectionProfile($profile)
    $state = [string]$manager.TetheringOperationalState
    if ($Action -eq 'Status') {
        Write-Output "Hotspot: $state; TUN source available: $([bool]$tunProfile)"
        exit 0
    }
    if ($state -notin 'On', 'Off') { throw "Wait for the hotspot to finish changing state: $state" }
    if ($Action -eq 'Toggle') { $Action = if ($state -eq 'On') { 'Stop' } else { 'Start' } }
    if ($Action -eq 'Stop') {
        if ($state -eq 'On') { Wait-TetheringOperation ($manager.StopTetheringAsync()) }
        Write-Output 'Hotspot: Off'
        exit 0
    }
    if ($state -eq 'On') { throw 'Hotspot already on. Stop it first to ensure the correct sharing source.' }
    if (-not $tunProfile) { throw "Turn on Clash TUN first; '$TunInterface' is not available." }
    if (-not (Test-ClashConnection)) { throw 'Clash connectivity test failed before starting the hotspot.' }

    try {
        Wait-TetheringOperation ($manager.StartTetheringAsync())
        $deadline = (Get-Date).AddSeconds(8)
        do {
            $wifiDirect = @(Get-NetAdapter -IncludeHidden | Where-Object {
                $_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Wi-Fi Direct Virtual Adapter*'
            })
            $gateway = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
                $_.InterfaceIndex -in $wifiDirect.ifIndex -and $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*'
            } | Select-Object -First 1
            if (-not $gateway) { Start-Sleep -Milliseconds 300 }
        } until ($gateway -or (Get-Date) -ge $deadline)
        if (-not $gateway) { throw 'The hotspot did not get an IPv4 gateway.' }
        if (-not (Test-ClashConnection)) { throw 'Clash connectivity failed after starting the hotspot.' }
        Write-Output "Hotspot: On; source: $TunInterface; gateway: $($gateway.IPAddress)"
    } catch {
        if ([string]$manager.TetheringOperationalState -ne 'Off') {
            try { Wait-TetheringOperation ($manager.StopTetheringAsync()) }
            catch { Write-Warning "Automatic stop failed: $($_.Exception.Message)" }
        }
        throw
    }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    if ($Interactive) { Read-Host 'Press Enter to close' | Out-Null }
    exit 1
}
