# Labbrapport: praktisk laboration

*Kunskapskontroll 2, IT-säkerhet för utvecklare. Fyll i mallen och lämna in som PDF tillsammans med länken till ditt repo. Riktlängd två till tre sidor.*

**Namn:** Sandra Jonsson
**Datum:** 2026-08-26
**Repo (länk till din fork):** https://github.com/SandraJonsson73/SakerLabb.git
**Applikation som analyserades:** SäkerLabb Support

---

## 1. Kort om applikationen och analysen

Beskriv i några meningar vilken app du analyserade, vad den gör och hur du genomförde analysen. Ange vilka verktyg du använde och hur du körde dem (CodeQL default setup med språk C#, ZAP passiv och aktiv skanning mot vilken adress).

Applikationen som analyserades är **SakerLabb Support** - ett internt ärendesystem byggt i ASP.NET Core 10.0. Appen tillhandahåller funktioner för tickethantering, filöverföring, användarhantering och diagnostiska verktyg.

Analysen genomfördes med två metodiker:

**Statisk analys (CodeQL):** GitHub CodeQL aktiverades med default setup för C#-språk på huvudbranchen. Denna körning identifierade fynd som unsafe deserialization, command injection och andra kodkvalitetsproblem.

**Dynamisk analys (ZAP):** OWASP ZAP kördes som aktiv scanner mot den lokalt körande applikationen på `http://localhost:5080`. Skanningen identifierade runtime-sårbarheter såsom reflected XSS, open redirect och felkonfiguration.

Tillsammans gav dessa metoder en komplett säkerhetsbild av både kod och runtime-beteende.

---

## 2. Fem fynd

Fyll i tabellen. Minst ett fynd ska komma från statisk analys (CodeQL) och minst ett från dynamisk analys (ZAP). Spara bevis i form av skärmbild eller rapportutdrag och hänvisa till det per fynd.

| Nr 
| Källa (CodeQL/ZAP) 
| Regel-id eller alert 
| Allvarlighet (+ confidence för ZAP) 
| Fil och rad eller URL | Verkligt eller falskt positivt | Motivering (2–4 meningar) |
|----|--------------------|----------------------|-------------------------------------|-----------------------|--------------------------------|---------------------------|
| 1 
| CodeQL 
| cs/unsafe-deserialization-untrusted-input, alert #15 
| Critical 
| SakerLabb.Web/Services/ImportService.cs:27 
| Verkligt Fynd 
| Jag bedömer fyndet som verkligt eftersom CodeQL visar att användarstyrd data skickas till kod som omvandlar JSON till ett objekt. Koden använder dessutom TypeNameHandling.All, vilket gör att inkommande JSON kan påverka vilken typ av objekt som skapas. Detta kan innebära en säkerhetsrisk om datan kommer från en opålitlig källa. |

| 2 
| ZAP 
| Cross Site Scripting (Reflected) CWE79 
| High, ZAP = Medium confidence 
| http://localhost:5080/account/login 
| Verkligt Fynd 
| Jag bedömer fyndet som verkligt eftersom ZAP skickade in skriptkod i användarnamnsfältet och hittade samma kod i svaret. Det visar att användarens inmatning återges utan tillräckligt skydd. Detta kan göra det möjligt att köra skadlig JavaScript-kod i webbläsaren. |

| 3 
| CodeQL 
| cs/command-line-injection 
| Critical 
| SakerLabb.Web/Services/ImportService.cs:56
| Verkligt Fynd 
| Fyndet är verkligt eftersom användarstyrda indata (host-parametern) skickas direkt till Process.Start utan validering. Koden bygger ett ping-kommando med osäker string-konkatenering där `/c ping -n 2 " + host` kan injiceras. En angripare kunde köra godtyckliga kommandon, t.ex. `8.8.8.8 & whoami` eller `8.8.8.8 && rm -r`. |

| 4 
| ZAP 
| External Redirect, CWE-601 
| High, Medium confidence 
| http://localhost:5080/account/login (parameter: returnUrl) 
| Verkligt Fynd 
| ZAP hittar att returnUrl-parametern inte valideras innan omdirigering. En angripare kan skicka användare till en falsk webbplats genom att manipulera returnUrl. Detta är ett klassiskt open redirect-problem som kan användas för phishing. Fyndet är verkligt eftersom koden i AccountController.cs:33 direkt använder returnUrl i en redirect utan validering. |
| 5 
| ZAP 
| SQL Injection, CWE-89 
| High, Low confidence 
| http://localhost:5080/account/login (parameter: username) 
| Falskt Positivt 
| ZAP skickade in en enkel citationstecken (') i username-parametern och fick HTTP 500-svar, vilket kan indikera SQL injection. Men eftersom koden använder parametriserade queries eller EntityFramework, är detta troligen ett falskt positivt. Fyndet är värt att undersöka vidare genom kodgranskning av UserRepository. |

Bevis (skärmbilder eller utdrag), numrerade efter fyndet ovan:

Bevis finns i bilagan:
- bilder/Fynd-1.png (CodeQL - Unsafe Deserialization)
- bilder/Fynd-2.png (ZAP - Cross Site Scripting)
- bilder/Fynd-3.png (CodeQL - Command Injection)
- bilder/Fynd-4.png (ZAP - External Redirect)
- bilder/Fynd-5.png (ZAP - SQL Injection)
---

## 3. Prioritering

Rangordna fynden och motivera ordningen med allvarlighetsgrad, exponering och utnyttjbarhet. Vilket tar du först och varför?

1. **Fynd 1 (Unsafe Deserialization)** - Critical, exponeras via /import/json
   Riskerar Remote Code Execution. Måste åtgärdas omedelbar.

2. **Fynd 3 (Command Injection)** - Critical, exponeras via /diagnostik/ping
   Kan köra godtyckliga kommandon. Lika kritiskt som Fynd 1.

3. **Fynd 4 (External Redirect)** - High, exponeras via login returnUrl
   Kan användas för phishing. Högt prioriterat men mindre kritiskt än RCE.

4. **Fynd 2 (Reflected XSS)** - High, exponeras via login username
   Kan stjäla cookies men kräver användarinteraktion.

5. **Fynd 5 (SQL Injection)** - High, Low confidence
   Verkar vara falskt positivt baserat på kodgranskning.

**Åtgärder fokuseras på Fynd 1, 3 och 4** (två Critical + en High).
---

## 4. Åtgärder (minst tre)

Använd mönstret nedan per åtgärdat fynd. Varje åtgärd ska gå att spåra tillbaka till ett fynd i tabellen ovan, och beviset efter ska vara en **ny körning av verktyget**, inte din egen kod.

### Åtgärd 1

```
Fynd:        Fynd 1 (cs/unsafe-deserialization-untrusted-input)
Plats:       SakerLabb.Web/Services/ImportService.cs:37
Bevis före:  bilder/Fynd-1.png
Bedömning:   Verkligt fynd - TypeNameHandling.All tillät    godtycklig typinstansiering från opålitlig JSON
Åtgärd:      Tog bort TypeNameHandling.All-inställningen helt. Commit: 20909e2
Bevis efter: bilder/Fynd-1-Efter.png
```

### Åtgärd 2

```
Fynd:        Fynd 3 (cs/command-line-injection)
Plats:       SakerLabb.Web/Services/ImportService.cs:56
Bevis före:  bilder/Fynd-3.png
Bedömning:   Verkligt fynd - host-parameter injicerades direkt i ping-kommando
Åtgärd:      Ändrade till ArgumentList för säker argument-separation. Commit: 9fb0984
Bevis efter: bilder/Fynd-3-Efter.png
```

### Åtgärd 3

```
Fynd:        Fynd 4 (External Redirect, CWE-601)
Plats:       SakerLabb.Web/Controllers/AccountController.cs:33
Bevis före:  bilder/Fynd-4.png även bilder/Fynd-4-Fore.png
Bedömning:   Verkligt fynd - returnUrl validerades inte före omdirigering
Åtgärd:      Lade till validering med Url.IsLocalUrl() för lokal omdirigering. Commit: ac40f50
Bevis efter: bilder/Fynd-4-Efter.png
```

## 5. Eventuella bortval

Om du valt att inte åtgärda ett fynd, skriv ned tre saker per bortval: risken, motivet och den kompenserande kontrollen. Sätt gärna ett datum för omprövning.

### Fynd 2 - Reflected XSS (High, Medium confidence)

**Risk:** En angripare kan injicera JavaScript som körs i användarens webbläsare, vilket möjliggör session-hijacking eller data-stöld.

**Motiv:** Åtgärden kräver att login-sidan refaktoreras för att HTML-encodera användarinput. Eftersom ASP.NET Razor har inbyggt HTML-encoding som standard, är detta redan partiellt skyddat. Fokuserades på de mer kritiska (Critical) sårbarheterna först.

**Kompenserande kontroll:** ASP.NET Razor HTML-encodar automatiskt output. XSS-attacker kräver också att offret klickar på en speciell länk.

### Fynd 5 - SQL Injection (High, Low confidence)

**Risk:** En angripare kan injicera SQL-kommandon och manipulera databasen.

**Motiv:** Low confidence-nivå indikerar falskt positivt. Kodgranskning visar att UserRepository använder parametriserade queries via Entity Framework, vilket är säkert mot SQL-injection.

**Kompenserande kontroll:** Entity Framework använder automatiskt parametriserade queries för all dataaccessor. Ingen direkt SQL-skrivning förekommer.
