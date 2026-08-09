<#
.SYNOPSIS
    Reconnaissance externe PASSIVE d'un domaine (surface d'attaque / OSINT),
    SANS aucune action offensive ni dégât. Vérifie la conformité e-mail
    (SPF/DKIM/DMARC), l'exposition et les mauvaises configurations, et cartographie
    les informations publiques. Rapport Excel (.xlsx) avec page KPI.

.DESCRIPTION
    Collecte uniquement des informations PUBLIQUES et effectue des contrôles
    NON INTRUSIFS :
        - DNS complet (A/AAAA/MX/NS/TXT/SOA/CAA/DNSSEC…)
        - Sécurité e-mail : SPF, DKIM (sélecteurs courants), DMARC, MTA-STS,
          TLS-RPT, BIMI, DNSSEC → verdict anti-usurpation
        - IP & ASN/organisation (RDAP), reverse DNS
        - Sous-domaines via journaux de transparence de certificats (crt.sh)
        - En-têtes de sécurité HTTP + version TLS/certificat
        - Test de transfert de zone DNS (AXFR) — non destructif
        - (Optionnel) scan de PORTS léger en simple connexion (-IncludePortScan)

    N'exécute AUCUN exploit, brute force, injection ou déni de service.

    ⚠  À n'utiliser que sur des domaines/actifs que vous POSSÉDEZ ou pour
       lesquels vous avez une AUTORISATION écrite. Le scan de ports (opt-in) est
       une action active : ne l'activez que sur vos propres actifs.

.PARAMETER Domain
    Domaine à analyser (ex : example.com).
.PARAMETER DkimSelectors
    Sélecteurs DKIM à tester (défaut : liste de sélecteurs courants).
.PARAMETER IncludePortScan
    Active un scan de ports léger (connexion TCP) sur les IP résolues.
.PARAMETER MaxSubdomains
    Nombre max de sous-domaines à résoudre (défaut : 150).
.PARAMETER OutputPath
    Chemin du .xlsx (défaut : Bureau).

.EXAMPLE
    .\Invoke-ExternalDomainRecon.ps1 -Domain example.com
    .\Invoke-ExternalDomainRecon.ps1 -Domain example.com -IncludePortScan

.NOTES
    Prérequis : Windows PowerShell 5.1+ (Resolve-DnsName), accès Internet,
    module ImportExcel (auto-installé). Auteur : Valérian DUFOUR / Claude

    NOTE TECHNIQUE : ce script n'utilise volontairement PAS
    System.Collections.Generic.List[object]. Sur certaines installations de
    Windows PowerShell 5.1, l'opérateur de sous-expression tableau @() appliqué
    à une List<object> lève "Argument types do not match". Les collections sont
    donc de simples tableaux PowerShell (+=), suffisants vu leur taille.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Domain,
    [string[]]$DkimSelectors = @('default','google','selector1','selector2','k1','k2','mail','dkim','s1','s2','smtp','mandrill','mxvault','zoho','everlytickey1','pm','fm1'),
    [switch]$IncludePortScan,
    [int]$MaxSubdomains = 150,
    [string]$OutputPath
)
$ErrorActionPreference = 'Continue'
$Author = 'Valérian DUFOUR / Claude'

# Le défaut d'OutputPath dépend de $Domain : il doit être calculé APRES le binding
# des paramètres (une valeur par défaut ne peut pas référencer un autre paramètre).
# 'DesktopDirectory' = chemin réel sur disque ('Desktop' est le dossier virtuel).
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    if ([string]::IsNullOrWhiteSpace($desktop) -or -not (Test-Path $desktop)) { $desktop = (Get-Location).Path }
    $OutputPath = Join-Path $desktop ("Recon_Externe_{0}_{1}.xlsx" -f ($Domain -replace '[^a-zA-Z0-9]','_'), (Get-Date -Format 'dd-MM-yyyy_HHmm'))
}

function Write-Step { param($m) Write-Host "[+] $m" -ForegroundColor Cyan }
if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) { throw "Resolve-DnsName requis (Windows PowerShell)." }
if (-not (Get-Module -ListAvailable -Name ImportExcel)) {
    Write-Step "Installation d'ImportExcel..."
    try {
        if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
            Install-PackageProvider -Name NuGet -Scope CurrentUser -Force -ErrorAction Stop | Out-Null
        }
        Install-Module ImportExcel -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    } catch { throw "Impossible d'installer ImportExcel. Lancez : Install-Module ImportExcel -Scope CurrentUser" }
}
Import-Module ImportExcel -ErrorAction Stop
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 } catch {}

$script:findings = @()
function Add-Finding { param([string]$Sev,[string]$Cat,[string]$Constat,[string]$Detail,[string]$Reco)
    $script:findings += [PSCustomObject]@{ 'Sévérité'=$Sev; 'Catégorie'=$Cat; 'Constat'=$Constat; 'Détail'=$Detail; 'Recommandation'=$Reco } }
function DnsTxt { param($Name) try { (Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop) | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') } } catch { @() } }
function DnsGet { param($Name,$Type) try { Resolve-DnsName -Name $Name -Type $Type -ErrorAction Stop } catch { @() } }

Write-Step "Cible : $Domain"

# ==========================================================================
# 1. DNS
# ==========================================================================
Write-Step "Collecte DNS..."
$dnsRows = @()
$ipList  = @()
foreach ($t in 'A','AAAA','MX','NS','SOA','TXT','CAA') {
    foreach ($r in (DnsGet $Domain $t)) {
        $val = switch ($t) {
            'A' { $r.IPAddress } 'AAAA' { $r.IPAddress }
            'MX' { "$($r.NameExchange) (pref $($r.Preference))" }
            'NS' { $r.NameHost } 'SOA' { "$($r.PrimaryServer) / $($r.NameAdministrator)" }
            'TXT' { ($r.Strings -join '') } 'CAA' { "$($r.Flags) $($r.Tag) $($r.Value)" }
            default { "$r" }
        }
        if ($val) { $dnsRows += [PSCustomObject]@{ 'Type'=$t; 'Valeur'="$val" } }
        if (($t -eq 'A' -or $t -eq 'AAAA') -and $r.IPAddress -and $ipList -notcontains $r.IPAddress) { $ipList += "$($r.IPAddress)" }
    }
}
# IP des MX
$mxHosts = @((DnsGet $Domain 'MX') | ForEach-Object { $_.NameExchange } | Where-Object { $_ })
foreach ($mx in $mxHosts) {
    foreach ($r in (DnsGet $mx 'A')) {
        if ($r.IPAddress -and $ipList -notcontains $r.IPAddress) { $ipList += "$($r.IPAddress)" }
    }
}
# DNSSEC
$dnssec = @(DnsGet $Domain 'DNSKEY').Count -gt 0
$dnsRows += [PSCustomObject]@{ 'Type'='DNSSEC'; 'Valeur'=$(if ($dnssec) {'Signé (DNSKEY présent)'} else {'Non signé'}) }
if (-not $dnssec) { Add-Finding 'Moyen' 'DNS' 'DNSSEC non activé' 'Aucun DNSKEY publié' 'Activer DNSSEC pour protéger l''intégrité DNS' }

# ==========================================================================
# 2. Sécurité e-mail
# ==========================================================================
Write-Step "Analyse de la sécurité e-mail (SPF/DKIM/DMARC)..."
$mail = @()
# SPF
$spf = (DnsTxt $Domain) | Where-Object { $_ -match '^v=spf1' } | Select-Object -First 1
if ($spf) {
    $mail += [PSCustomObject]@{ 'Contrôle'='SPF'; 'État'='Présent'; 'Valeur'=$spf }
    $lookups = ([regex]::Matches($spf,'(?i)(include:|redirect=|\ba\b|\bmx\b|\bptr\b|exists:)')).Count
    if ($spf -match '(\+all|\?all)') { Add-Finding 'Élevé' 'E-mail' 'SPF trop permissif' "Politique : $($Matches[1])" 'Utiliser -all (hard fail) ou au minimum ~all' }
    elseif ($spf -notmatch '(~all|-all)') { Add-Finding 'Moyen' 'E-mail' 'SPF sans mécanisme all explicite' $spf 'Terminer par -all' }
    if ($lookups -gt 10) { Add-Finding 'Moyen' 'E-mail' 'SPF : trop de recherches DNS' "~$lookups (> 10 = permerror)" 'Réduire les include/mécanismes' }
} else {
    $mail += [PSCustomObject]@{ 'Contrôle'='SPF'; 'État'='ABSENT'; 'Valeur'='' }
    Add-Finding 'Élevé' 'E-mail' 'SPF absent' 'Aucun enregistrement v=spf1' 'Publier un enregistrement SPF'
}
# DKIM
$dkimFound = @()
foreach ($sel in $DkimSelectors) {
    $rec = (DnsTxt "$sel._domainkey.$Domain") | Where-Object { $_ -match 'v=DKIM1|p=' } | Select-Object -First 1
    if ($rec) { $dkimFound += $sel; $mail += [PSCustomObject]@{ 'Contrôle'="DKIM ($sel)"; 'État'='Présent'; 'Valeur'=($rec.Substring(0,[Math]::Min(80,$rec.Length))+'…') } }
}
if (@($dkimFound).Count -eq 0) {
    $mail += [PSCustomObject]@{ 'Contrôle'='DKIM'; 'État'='Non trouvé (sélecteurs courants)'; 'Valeur'='' }
    Add-Finding 'Moyen' 'E-mail' 'DKIM non détecté' 'Aucun sélecteur courant trouvé (peut exister sous un autre nom)' 'Vérifier/configurer DKIM'
}
# DMARC
$dmarc = (DnsTxt "_dmarc.$Domain") | Where-Object { $_ -match '^v=DMARC1' } | Select-Object -First 1
$dmarcVerdict = 'Non conforme'
if ($dmarc) {
    $mail += [PSCustomObject]@{ 'Contrôle'='DMARC'; 'État'='Présent'; 'Valeur'=$dmarc }
    $p = ([regex]::Match($dmarc,'(?i)p=([a-z]+)')).Groups[1].Value.ToLower()
    $rua = $dmarc -match '(?i)rua='
    switch ($p) {
        'reject'    { $dmarcVerdict='Conforme (p=reject)' }
        'quarantine'{ $dmarcVerdict='Partiel (p=quarantine)'; Add-Finding 'Moyen' 'E-mail' 'DMARC en quarantaine' 'p=quarantine' 'Passer à p=reject après validation' }
        'none'      { $dmarcVerdict='Faible (p=none)'; Add-Finding 'Élevé' 'E-mail' 'DMARC en mode surveillance' 'p=none : usurpation non bloquée' 'Renforcer vers quarantine puis reject' }
        default     { $dmarcVerdict='Présent (politique inconnue)' }
    }
    if (-not $rua) { Add-Finding 'Info' 'E-mail' 'DMARC sans rapport agrégé (rua)' 'Pas de rua=' 'Ajouter rua= pour recevoir les rapports' }
} else {
    $mail += [PSCustomObject]@{ 'Contrôle'='DMARC'; 'État'='ABSENT'; 'Valeur'='' }
    Add-Finding 'Critique' 'E-mail' 'DMARC absent — usurpation possible' 'Aucun enregistrement _dmarc' 'Publier un DMARC (p=reject à terme)'
}
# MTA-STS / TLS-RPT / BIMI
$mtasts = (DnsTxt "_mta-sts.$Domain") | Where-Object { $_ -match 'v=STSv1' } | Select-Object -First 1
$mail += [PSCustomObject]@{ 'Contrôle'='MTA-STS'; 'État'=$(if ($mtasts) {'Présent'} else {'Absent'}); 'Valeur'="$mtasts" }
$tlsrpt = (DnsTxt "_smtp._tls.$Domain") | Where-Object { $_ -match 'v=TLSRPTv1' } | Select-Object -First 1
$mail += [PSCustomObject]@{ 'Contrôle'='TLS-RPT'; 'État'=$(if ($tlsrpt) {'Présent'} else {'Absent'}); 'Valeur'="$tlsrpt" }
$bimi = (DnsTxt "default._bimi.$Domain") | Where-Object { $_ -match 'v=BIMI1' } | Select-Object -First 1
$mail += [PSCustomObject]@{ 'Contrôle'='BIMI'; 'État'=$(if ($bimi) {'Présent'} else {'Absent'}); 'Valeur'="$bimi" }

# ==========================================================================
# 3. WHOIS/RDAP domaine + IP & ASN
# ==========================================================================
Write-Step "RDAP (WHOIS) et informations IP/ASN..."
$whois = @()
try {
    $rd = Invoke-RestMethod -Uri "https://rdap.org/domain/$Domain" -TimeoutSec 15 -ErrorAction Stop
    $reg = ''
    $regEntity = @($rd.entities) | Where-Object { $_.roles -contains 'registrar' } | Select-Object -First 1
    if ($regEntity -and $regEntity.vcardArray -and $regEntity.vcardArray.Count -ge 2) {
        $reg = (@($regEntity.vcardArray[1]) | Where-Object { $_[0] -eq 'fn' } | ForEach-Object { $_[3] }) -join ''
    }
    foreach ($e in @($rd.events)) { $whois += [PSCustomObject]@{ 'Champ'="Date : $($e.eventAction)"; 'Valeur'="$($e.eventDate)" } }
    $whois += [PSCustomObject]@{ 'Champ'='Registrar'; 'Valeur'="$reg" }
    $whois += [PSCustomObject]@{ 'Champ'='Statuts'; 'Valeur'=(@($rd.status) -join ', ') }
    $whois += [PSCustomObject]@{ 'Champ'='Serveurs de noms'; 'Valeur'=((@($rd.nameservers.ldhName)) -join ', ') }
} catch { $whois += [PSCustomObject]@{ 'Champ'='RDAP domaine'; 'Valeur'="Indisponible : $($_.Exception.Message)" } }

$ipRows = @()
foreach ($ip in $ipList) {
    $ptr=''; try { $ptr = (Resolve-DnsName -Name $ip -Type PTR -ErrorAction Stop | Select-Object -First 1).NameHost } catch {}
    $org=''; $asn=''; $cc=''
    try { $r = Invoke-RestMethod -Uri "https://rdap.org/ip/$ip" -TimeoutSec 12 -ErrorAction Stop; $org=$r.name; $cc=$r.country
          $asn = (@($r.entities) | Where-Object { $_.roles -contains 'registrant' -or $_.handle } | Select-Object -First 1).handle } catch {}
    $ipRows += [PSCustomObject]@{ 'IP'=$ip; 'Reverse DNS (PTR)'=$ptr; 'Réseau/Org'=$org; 'Handle/ASN'=$asn; 'Pays'=$cc }
}

# ==========================================================================
# 4. Sous-domaines (CT logs) + AXFR
# ==========================================================================
Write-Step "Énumération passive des sous-domaines (crt.sh)..."
$subs = @()
# crt.sh renvoie régulièrement 404/502 sous charge : on tente plusieurs formes
# d'URL et on réessaie avant d'abandonner.
$ctUrls = @("https://crt.sh/?q=%25.$Domain&output=json", "https://crt.sh/?identity=%25.$Domain&output=json")
$ctOk = $false
foreach ($ctUrl in $ctUrls) {
    if ($ctOk) { break }
    for ($try=1; $try -le 3; $try++) {
        try {
            $ct = Invoke-RestMethod -Uri $ctUrl -TimeoutSec 60 -UserAgent 'Mozilla/5.0 (ExternalDomainRecon)' -ErrorAction Stop
            $subs = @($ct | ForEach-Object { $_.name_value -split "`n" } |
                        ForEach-Object { $_.Trim().TrimStart('*').TrimStart('.').ToLower() } |
                        Where-Object { $_ -like "*.$Domain" -or $_ -eq $Domain } |
                        Select-Object -Unique)
            $ctOk = $true
            break
        } catch {
            $code = ''
            try { $code = [int]$_.Exception.Response.StatusCode } catch {}
            if ($code -eq 404) { $ctOk = $true; break }   # pas de certificat connu : rien à énumérer
            Start-Sleep -Seconds 3
        }
    }
}
if (-not $ctOk) { Write-Warning "crt.sh indisponible — énumération des sous-domaines ignorée." }
elseif (@($subs).Count -eq 0) { Write-Step "Aucun sous-domaine trouvé dans les CT logs." }

$subRows = @()
$subTotal = [Math]::Min(@($subs).Count, $MaxSubdomains)
$i=0
foreach ($s in (@($subs) | Select-Object -First $MaxSubdomains)) {
    $i++
    Write-Progress -Activity 'Résolution sous-domaines' -Status "$s ($i/$subTotal)" -PercentComplete ([int](($i/[Math]::Max($subTotal,1))*100))
    $ips = @((DnsGet $s 'A') | ForEach-Object { $_.IPAddress }) -join ', '
    $subRows += [PSCustomObject]@{ 'Sous-domaine'=$s; 'IP(s)'=$ips; 'Résolu'=$(if ($ips) {'Oui'} else {'Non'}) }
}
Write-Progress -Activity 'Résolution sous-domaines' -Completed
if (@($subs).Count -gt 50) { Add-Finding 'Info' 'Surface' 'Surface d''attaque étendue' "$(@($subs).Count) sous-domaines dans les CT logs" 'Réduire l''exposition ; retirer les sous-domaines obsolètes' }

# AXFR (transfert de zone) — non destructif
Write-Step "Test de transfert de zone (AXFR)..."
function Test-AXFR { param($NsHost,$Zone)
    $tc = $null
    try {
        $nsIp = (Resolve-DnsName -Name $NsHost -Type A -ErrorAction Stop | Select-Object -First 1).IPAddress
        if (-not $nsIp) { return $null }
        $tc = New-Object System.Net.Sockets.TcpClient; $iar=$tc.BeginConnect($nsIp,53,$null,$null)
        if (-not $iar.AsyncWaitHandle.WaitOne(2500,$false) -or -not $tc.Connected) { $tc.Close(); return $null }
        $stream=$tc.GetStream(); $stream.ReadTimeout=4000
        $q = New-Object 'System.Collections.Generic.List[byte]'
        $id=Get-Random -Minimum 1 -Maximum 65000; $q.Add([byte]($id -shr 8)); $q.Add([byte]($id -band 0xFF))
        0,0,0,1,0,0,0,0,0,0 | ForEach-Object { $q.Add([byte]$_) }   # flags(2) + QDCOUNT=1 + AN/NS/AR=0
        foreach ($lbl in $Zone.Split('.')) { $q.Add([byte]$lbl.Length); [Text.Encoding]::ASCII.GetBytes($lbl) | ForEach-Object { $q.Add($_) } }
        $q.Add(0); $q.Add(0); $q.Add(252); $q.Add(0); $q.Add(1)       # QNAME end + QTYPE=AXFR(252) + QCLASS=IN
        $msg=$q.ToArray(); $len=[byte[]]@([byte]($msg.Length -shr 8),[byte]($msg.Length -band 0xFF))
        $stream.Write($len,0,2); $stream.Write($msg,0,$msg.Length); $stream.Flush()
        $hdr=New-Object byte[] 2; $read=$stream.Read($hdr,0,2); if ($read -lt 2) { $tc.Close(); return $null }
        $rlen=($hdr[0] -shl 8) -bor $hdr[1]
        if ($rlen -lt 12) { $tc.Close(); return $null }
        $buf=New-Object byte[] ([Math]::Min($rlen,64))
        # Read() peut renvoyer moins que demandé : boucler jusqu'à remplir l'en-tête
        $got=0; while ($got -lt $buf.Length) { $n=$stream.Read($buf,$got,$buf.Length-$got); if ($n -le 0) { break }; $got+=$n }
        $tc.Close()
        if ($got -lt 8) { return $null }
        $rcode = $buf[3] -band 0x0F; $ancount = ($buf[6] -shl 8) -bor $buf[7]
        return [PSCustomObject]@{ NS=$NsHost; Allowed=($rcode -eq 0 -and $ancount -ge 1); AnswerCount=$ancount; RCode=$rcode }
    } catch { if ($tc) { try { $tc.Close() } catch {} }; return $null }
}
$axfrRows = @()
foreach ($nsHost in (@((DnsGet $Domain 'NS') | ForEach-Object { $_.NameHost } | Where-Object { $_ }))) {
    $res = Test-AXFR $nsHost $Domain
    if ($res) {
        $axfrRows += [PSCustomObject]@{ 'Serveur NS'=$res.NS; 'Transfert autorisé'=$(if ($res.Allowed) {'OUI'} else {'Non'}); 'RCode'=$res.RCode; 'Réponses'=$res.AnswerCount }
        if ($res.Allowed) { Add-Finding 'Élevé' 'DNS' 'Transfert de zone (AXFR) autorisé' "Serveur $nsHost" 'Restreindre l''AXFR aux serveurs secondaires autorisés' }
    }
}

# ==========================================================================
# 5. HTTP & TLS
# ==========================================================================
Write-Step "En-têtes HTTP et TLS..."
$webRows = @()
foreach ($hostName in @($Domain,"www.$Domain")) {
    $url = "https://$hostName"
    try {
        $resp = Invoke-WebRequest -Uri $url -TimeoutSec 12 -MaximumRedirection 3 -UseBasicParsing -ErrorAction Stop
        $h = $resp.Headers
        $webRows += [PSCustomObject]@{
            'Hôte'=$hostName; 'Code'=$resp.StatusCode; 'Serveur'="$($h['Server'])"
            'HSTS'=$(if ($h['Strict-Transport-Security']) {'Oui'} else {'Non'})
            'CSP'=$(if ($h['Content-Security-Policy']) {'Oui'} else {'Non'})
            'X-Frame-Options'=$(if ($h['X-Frame-Options']) {'Oui'} else {'Non'})
            'X-Content-Type-Options'=$(if ($h['X-Content-Type-Options']) {'Oui'} else {'Non'})
        }
        if (-not $h['Strict-Transport-Security']) { Add-Finding 'Moyen' 'Web' "HSTS absent ($hostName)" 'Pas d''en-tête Strict-Transport-Security' 'Activer HSTS' }
        if (-not $h['Content-Security-Policy'])   { Add-Finding 'Info' 'Web' "CSP absente ($hostName)" 'Pas de Content-Security-Policy' 'Définir une CSP' }
        if ("$($h['Server'])" -match '\d')        { Add-Finding 'Info' 'Web' "Bannière serveur exposée ($hostName)" "$($h['Server'])" 'Masquer la version du serveur' }
    } catch { $webRows += [PSCustomObject]@{ 'Hôte'=$hostName; 'Code'='N/A'; 'Serveur'="$($_.Exception.Message)"; 'HSTS'='';'CSP'='';'X-Frame-Options'='';'X-Content-Type-Options'='' } }
    # TLS
    $tcp = $null; $ssl = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient; $ia=$tcp.BeginConnect($hostName,443,$null,$null)
        if ($ia.AsyncWaitHandle.WaitOne(3000,$false) -and $tcp.Connected) {
            # Le callback doit être un vrai délégué, pas un simple scriptblock
            $cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($sndr,$cert,$chain,$errors) $true }
            $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(),$false,$cb)
            $ssl.AuthenticateAsClient($hostName)
            $proto = "$($ssl.SslProtocol)"; $cert = $ssl.RemoteCertificate
            $exp=''; $iss=''
            if ($cert) { $c2 = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cert; $exp=$c2.NotAfter.ToString('dd-MM-yyyy'); $iss=$c2.Issuer }
            $webRows += [PSCustomObject]@{ 'Hôte'="$hostName (TLS)"; 'Code'=$proto; 'Serveur'="Cert expire $exp"; 'HSTS'=''; 'CSP'=''; 'X-Frame-Options'=''; 'X-Content-Type-Options'="$iss" }
            if ($proto -match 'Tls11|Tls10|Ssl3|Ssl2') { Add-Finding 'Élevé' 'TLS' "Protocole TLS obsolète ($hostName)" $proto 'Désactiver TLS 1.0/1.1 et SSL' }
        }
    } catch {}
    finally { if ($ssl) { try { $ssl.Dispose() } catch {} }; if ($tcp) { try { $tcp.Close() } catch {} } }
}

# ==========================================================================
# 6. Ports (optionnel)
# ==========================================================================
$portRows = @()
if ($IncludePortScan) {
    Write-Step "Scan de ports léger (connexion TCP)..."
    $ports = [ordered]@{}
    @{21='FTP';22='SSH';23='Telnet';25='SMTP';53='DNS';80='HTTP';110='POP3';135='RPC';139='NetBIOS';143='IMAP';443='HTTPS';445='SMB';1433='MSSQL';3306='MySQL';3389='RDP';5432='PostgreSQL';5900='VNC';6379='Redis';8080='HTTP-alt';8443='HTTPS-alt';9200='Elasticsearch';27017='MongoDB'}.GetEnumerator() |
        Sort-Object { [int]$_.Key } | ForEach-Object { $ports[[int]$_.Key] = $_.Value }
    $risky = @(21,23,135,139,445,1433,3306,3389,5432,5900,6379,9200,27017)
    foreach ($ip in $ipList) {
        foreach ($p in @($ports.Keys)) {
            $open=$false
            try { $t=New-Object System.Net.Sockets.TcpClient; $a=$t.BeginConnect($ip,[int]$p,$null,$null); if ($a.AsyncWaitHandle.WaitOne(700,$false) -and $t.Connected){$open=$true}; $t.Close() } catch {}
            if ($open) {
                $rk = ($risky -contains [int]$p)
                $portRows += [PSCustomObject]@{ 'IP'=$ip; 'Port'=$p; 'Service'=$ports[$p]; 'Sensible'=$(if ($rk) {'Oui'} else {'Non'}) }
                if ($rk) { Add-Finding 'Élevé' 'Exposition' "Port sensible exposé : $p/$($ports[$p])" "$ip" 'Restreindre/fermer ce port depuis Internet' }
            }
        }
    }
} else { Write-Step "Scan de ports non activé (-IncludePortScan pour l'activer sur VOS actifs)." }

# ==========================================================================
# KPI + Export
# ==========================================================================
$findings = @($script:findings)
$crit=@($findings | Where-Object { $_.'Sévérité' -eq 'Critique' }).Count
$elev=@($findings | Where-Object { $_.'Sévérité' -eq 'Élevé' }).Count
$moy =@($findings | Where-Object { $_.'Sévérité' -eq 'Moyen' }).Count
$info=@($findings | Where-Object { $_.'Sévérité' -eq 'Info' }).Count
$total=$findings.Count
$axfrOpen = @($findings | Where-Object { $_.Constat -like '*AXFR*' }).Count -gt 0
Write-Step ("{0} constat(s) | critiques {1} | élevés {2} | moyens {3}. Verdict DMARC : {4}" -f $total,$crit,$elev,$moy,$dmarcVerdict)

Write-Step "Génération Excel : $OutputPath"
$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
if (Test-Path $OutputPath) { Remove-Item $OutputPath -Force }
$script:excel=$null
function Add-Sheet { param($Data,$Sheet,$Table)
    $rows = @($Data)
    if ($rows.Count -eq 0) { $rows = @([PSCustomObject]@{ Information='Aucun élément' }) }
    # -AutoFilter est incompatible avec -TableName dans ImportExcel : le tableau
    # fournit déjà ses propres filtres.
    $script:excel = if ($null -eq $script:excel) { $rows | Export-Excel -Path $OutputPath -WorksheetName $Sheet -AutoSize -FreezeTopRow -BoldTopRow -TableName $Table -TableStyle 'Medium2' -PassThru }
                    else { $rows | Export-Excel -ExcelPackage $script:excel -WorksheetName $Sheet -AutoSize -FreezeTopRow -BoldTopRow -TableName $Table -TableStyle 'Medium2' -PassThru }
}
$sevOrder = @{ 'Critique'=0;'Élevé'=1;'Moyen'=2;'Info'=3 }
$findSorted = $findings | Sort-Object @{Expression={ $sevOrder["$($_.'Sévérité')"] }}, 'Catégorie'
Add-Sheet $findSorted 'Constats' 'Constats'
if ($total -gt 0) {
    $ws=$script:excel.Workbook.Worksheets['Constats']; $hr=$ws.Dimension.Start.Row
    $rg="A{0}:{1}{2}" -f ($hr+1),[OfficeOpenXml.ExcelCellAddress]::GetColumnLetter($ws.Dimension.End.Column),$ws.Dimension.End.Row
    Add-ConditionalFormatting -Worksheet $ws -Address $rg -RuleType Expression -ConditionValue ('=$A{0}="Critique"' -f ($hr+1)) -BackgroundColor ([System.Drawing.Color]::FromArgb(255,199,206)) -Bold
    Add-ConditionalFormatting -Worksheet $ws -Address $rg -RuleType Expression -ConditionValue ('=$A{0}="Élevé"' -f ($hr+1)) -BackgroundColor ([System.Drawing.Color]::FromArgb(255,199,206))
    Add-ConditionalFormatting -Worksheet $ws -Address $rg -RuleType Expression -ConditionValue ('=$A{0}="Moyen"' -f ($hr+1)) -BackgroundColor ([System.Drawing.Color]::FromArgb(255,235,156))
}
Add-Sheet $mail    'Sécurité e-mail' 'SecuMail'
Add-Sheet $dnsRows 'DNS' 'DNS'
Add-Sheet $ipRows  'IP & ASN' 'IPASN'
Add-Sheet $whois   'WHOIS (RDAP)' 'WHOIS'
Add-Sheet $subRows 'Sous-domaines' 'SousDomaines'
Add-Sheet $webRows 'HTTP & TLS' 'HTTPTLS'
Add-Sheet $axfrRows 'AXFR' 'AXFR'
if ($IncludePortScan) { Add-Sheet $portRows 'Ports' 'Ports' }
$excel=$script:excel

$nbIp   = @($ipRows).Count
$nbSubs = @($subs).Count
$wsK = Add-Worksheet -ExcelPackage $excel -WorksheetName 'Synthèse (KPI)' -MoveToStart
$wsK.Cells['B2'].Value = "Reconnaissance externe — $Domain"
$wsK.Cells['B2'].Style.Font.Size=16; $wsK.Cells['B2'].Style.Font.Bold=$true; $wsK.Cells['B2:E2'].Merge=$true
$wsK.Cells['B3'].Value = ("Date : {0}" -f (Get-Date -Format 'dd-MM-yyyy HH:mm'))
$wsK.Cells['B4'].Value = ("Auteur : {0}  |  Analyse PASSIVE, non intrusive" -f $Author)
$kpis = @(
    ,@('Verdict DMARC / anti-usurpation', $dmarcVerdict, $(if ($dmarcVerdict -like 'Conforme*') {'green'} elseif ($dmarcVerdict -like 'Partiel*') {'orange'} else {'red'}))
    ,@('DNSSEC', $(if ($dnssec) {'Signé'} else {'Non signé'}), $(if ($dnssec) {'green'} else {'orange'}))
    ,@('Constats critiques', $crit, 'red')
    ,@('Constats élevés', $elev, 'red')
    ,@('Constats moyens', $moy, 'orange')
    ,@('Constats info', $info, $null)
    ,@('Adresses IP découvertes', $nbIp, $null)
    ,@('Sous-domaines (CT logs)', $nbSubs, $null)
    ,@('Transfert de zone (AXFR) autorisé', $(if ($axfrOpen) {'OUI'} else {'Non'}), $(if ($axfrOpen) {'red'} else {'green'}))
)
if ($IncludePortScan) {
    $nbExpo = @($findings | Where-Object { $_.'Catégorie' -eq 'Exposition' }).Count
    $kpis += ,@('Ports sensibles exposés', $nbExpo, 'red')
}
$r=7; $wsK.Cells["B$r"].Value='Indicateur'; $wsK.Cells["C$r"].Value='Valeur'
$wsK.Cells["B$r`:C$r"].Style.Font.Bold=$true
$wsK.Cells["B$r`:C$r"].Style.Fill.PatternType=[OfficeOpenXml.Style.ExcelFillStyle]::Solid
$wsK.Cells["B$r`:C$r"].Style.Fill.BackgroundColor.SetColor([System.Drawing.Color]::FromArgb(68,114,196))
$wsK.Cells["B$r`:C$r"].Style.Font.Color.SetColor([System.Drawing.Color]::White)
foreach ($k in $kpis) {
    $r++
    $wsK.Cells["B$r"].Value=$k[0]; $wsK.Cells["C$r"].Value=$k[1]
    $col=$null
    switch ($k[2]) {
        'red'    { $col=[System.Drawing.Color]::FromArgb(255,199,206) }
        'orange' { $col=[System.Drawing.Color]::FromArgb(255,235,156) }
        'green'  { $col=[System.Drawing.Color]::FromArgb(198,239,206) }
    }
    if ($col) { $wsK.Cells["C$r"].Style.Fill.PatternType=[OfficeOpenXml.Style.ExcelFillStyle]::Solid; $wsK.Cells["C$r"].Style.Fill.BackgroundColor.SetColor($col); $wsK.Cells["C$r"].Style.Font.Bold=$true }
}
$wsK.Column(2).Width=40; $wsK.Column(3).Width=34
Close-ExcelPackage $excel
Write-Host ("`n[OK] Rapport généré : {0}" -f $OutputPath) -ForegroundColor Green
