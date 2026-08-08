# External Domain Recon — Reconnaissance externe passive

Script PowerShell d'**analyse externe non intrusive** d'un domaine (surface
d'attaque / OSINT). Il vérifie la **conformité e-mail (SPF/DKIM/DMARC)**,
recense les **IP et informations publiques**, et signale les **mauvaises
configurations** exploitables — **sans aucune action offensive ni dégât**.

## ⚠ Cadre d'utilisation
À n'utiliser que sur des **domaines/actifs que vous possédez** ou pour lesquels
vous avez une **autorisation écrite**. Le script est **passif par défaut** :
DNS, enregistrements publics, journaux de transparence de certificats, en-têtes
HTTP, TLS. Il **n'exécute aucun exploit, brute force, injection ni déni de
service**. Le **scan de ports** (`-IncludePortScan`) est une action *active* en
simple connexion TCP — à n'activer que sur vos propres actifs.

## Ce que le script analyse

| Domaine | Contrôles |
|---|---|
| **DNS** | A, AAAA, MX, NS, SOA, TXT, CAA, DNSSEC |
| **Sécurité e-mail** | SPF (permissivité, nb de lookups), DKIM (sélecteurs courants), **DMARC** (p=none/quarantine/reject, rua), MTA-STS, TLS-RPT, BIMI → **verdict anti-usurpation** |
| **IP & ASN** | IP du domaine et des MX, reverse DNS (PTR), organisation/réseau via RDAP |
| **WHOIS** | Registrar, dates, statuts, serveurs de noms (RDAP) |
| **Sous-domaines** | Énumération **passive** via les journaux de transparence de certificats (crt.sh) |
| **HTTP & TLS** | En-têtes de sécurité (HSTS, CSP, X-Frame-Options…), bannière serveur, version TLS et certificat |
| **AXFR** | Test de **transfert de zone** DNS (non destructif) |
| **Ports** *(opt-in)* | Scan léger en simple connexion, ports sensibles signalés |

Chaque problème est consolidé dans une feuille **Constats** avec une **sévérité**
(Critique / Élevé / Moyen / Info) et une **recommandation**. Une page **KPI**
synthétise le verdict DMARC, DNSSEC, les constats par sévérité, le nombre d'IP
et de sous-domaines, l'AXFR, etc.

## Utilisation

```powershell
# Analyse passive complète
.\Invoke-ExternalDomainRecon.ps1 -Domain example.com

# En incluant un scan de ports léger (vos actifs uniquement)
.\Invoke-ExternalDomainRecon.ps1 -Domain example.com -IncludePortScan

# Sélecteurs DKIM personnalisés
.\Invoke-ExternalDomainRecon.ps1 -Domain example.com -DkimSelectors default,selector1,mail
```

Le rapport `.xlsx` est déposé sur le Bureau. Feuilles : Synthèse (KPI), Constats,
Sécurité e-mail, DNS, IP & ASN, WHOIS (RDAP), Sous-domaines, HTTP & TLS, AXFR,
(Ports si activé).

## Prérequis
- **Windows PowerShell 5.1+** (`Resolve-DnsName`)
- **Accès Internet** (DNS + RDAP + crt.sh)
- Module **ImportExcel** (auto-installé)

## Auteur
Valérian DUFOUR / Claude
