/* Kallubi Site Check 1.2.1 · page logic. No inline JS, no third-party code except Cloudflare Turnstile (only when configured).
   All values from the report are escaped before they reach the page. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var C = function (s) { return '<code>' + esc(s) + '</code>'; };
  var lang = 'en', last = null, cfg = { ts: null, limit: 20, remaining: null, enabled: true };

  /* ---------------- texts ---------------- */
  var UI = {
    en: {
      skip: 'Skip to the check', brandSub: 'Explorer tool', eyebrow: 'Explorer tool · Website check', h1a: 'Check a website', h1b: 'before you trust it.',
      lead: 'Warning signs of fake sites, HTTPS, security headers, outdated code, DNS and speed – in one passive check. We load the public page once, like a normal visitor. No attacks, no scans.',
      label: 'Website address', go: 'Check', hint: 'Only the start page is loaded. Results are cached for 10 minutes.', try: 'Try:',
      loading: 'Checking', step1: 'Check the address and DNS', step2: 'Load the start page once', step3: 'Look up the certificate in public logs', step4: 'Read headers, code and forms', step5: 'Put the report together',
      whatH: 'What we check', f1h: 'Warning signs', f1p: 'Public warning list (CERT Polska), look-alike names, very young domains, fields asking for recovery words, fake login windows.', f1pG: 'Google Safe Browsing, public warning list (CERT Polska), look-alike names, very young domains, fields asking for recovery words, fake login windows.',
      f2h: 'HTTPS & certificate', f2p: 'Encryption, redirect to HTTPS, certificate lifetime from public CT logs, HSTS, mixed content.',
      f3h: 'Security headers', f3p: 'Content Security Policy, clickjacking protection, nosniff, referrer and permissions policy, cookies.',
      f4h: 'Code & libraries', f4p: 'Outdated JavaScript libraries with known flaws, scripts from other servers without integrity check.',
      f5h: 'DNS & e-mail', f5p: "DNSSEC, CAA, IPv6, SPF and DMARC against fake e-mails in the site's name.",
      f6h: 'Speed', f6p: 'Response time, page size, compression and redirects – measured from our server.',
      fairH: 'Fair and private', fair1: 'Passive only: one page load plus robots.txt and security.txt – no port scans, no attacks, no logins.',
      fair2: 'Privacy: we do not store your IP address, the addresses you check or your results. The daily limit uses a salted fingerprint that is deleted every day. A report stays in a short cache for 10 minutes, linked only to the checked address, never to you.',
      fair3: 'Abuse protection: Cloudflare Turnstile, a daily limit per visitor and a limit per checked site.',
      fair4: 'To answer, the domain name (never your data) goes to Cloudflare DNS, SSLMate Cert Spotter (certificates) and rdap.org (domain age). The public warning list of CERT Polska is downloaded as a whole; the address you check is never sent there.',
      fair4g: 'The checked address without its query part goes to Google Safe Browsing.',
      gsbNote: 'About Google Safe Browsing: Google works to provide the most accurate and up-to-date information about unsafe web resources. However, Google cannot guarantee that its information is comprehensive and error-free: some risky sites may not be identified, and some safe sites may be identified in error.',
      disc: 'Important: Kallubi Site Check never says a site is "safe". "No warning signs found" only means our automatic, passive checks found nothing at this moment. Scammers change sites quickly. Never enter recovery words or private keys on any website. No liability for decisions based on this report.',
      footNote: 'Passive checks · no IP logging · part of the Kallubi BSV ecosystem', privacy: 'Privacy', legal: 'Legal notice',
      quota: function (r, l) { return r + ' of ' + l + ' checks left today'; },
      vNone: 'No warning signs found', vNotice: 'Please look closely', vWarn: 'Warning signs found',
      vNoneSub: 'Our passive checks found nothing suspicious right now. That is not a guarantee.', vNoticeSub: 'Some points need a closer look before you enter data.', vWarnSub: 'Be careful. Do not enter passwords, recovery words or payment data here.',
      grade: 'Tech grade', score: function (s) { return s + ' / 100'; }, final: 'Checked page', status: 'HTTP status', when: 'Checked', took: 'Took', cached: 'from cache (checked in the last 10 min)', redirects: 'Redirects',
      nFail: function (n) { return n + ' serious'; }, nWarn: function (n) { return n + ' to improve'; }, nPass: function (n) { return n + ' fine'; }, nInfo: function (n) { return n + ' notes'; },
      copy: 'Copy report', copied: 'Copied ✓', again: 'New check', json: 'Download JSON', recheck: 'Check again',
      why: 'Why it matters', fix: 'For the site owner',
      gradeNote: 'The tech grade rates the technical setup (HTTPS, headers, code). It says nothing about whether the operator is honest – that is what the warning signs are for.',
      perfNote: 'Speed is measured once from the checking server, not from your device.',
      cats: { signs: 'Warning signs', tls: 'HTTPS & certificate', headers: 'Security headers', content: 'Code & content', files: 'Public files', dns: 'DNS & e-mail', perf: 'Speed' },
      st: { pass: 'Fine', warn: 'Improve', fail: 'Serious', info: 'Note' },
      errs: {
        url_empty: 'Please enter a website address, e.g. example.com.', url_invalid: 'That does not look like a website address.', url_too_long: 'That address is too long.',
        scheme_not_allowed: 'Only http:// and https:// addresses can be checked.', credentials_not_allowed: 'Addresses with a user name or password are not allowed.',
        port_not_allowed: 'Only the normal web ports are checked (no :8080 etc.).', host_invalid: 'That domain name is not valid.', ip_not_allowed: 'Please enter a domain name, not an IP address.',
        host_not_public: 'This address points to a private or internal network. Only public websites are checked.', host_self: 'Site Check does not check itself.',
        dns_failed: 'The name service did not answer. Please try again in a moment.', dns_nxdomain: 'This domain does not exist.', dns_no_address: 'This domain has no web server address.',
        fetch_failed: 'The website did not answer.', fetch_timeout: 'The website took too long to answer.', tls_error: 'The secure connection failed (certificate problem).',
        bad_redirect: 'The website redirects to an address we do not follow.', too_many_redirects: 'Too many redirects.', check_timeout: 'The check took too long. Please try again later.',
        limit_visitor: 'You have used all checks for today. Please come back tomorrow.', limit_host: 'This website was checked very often in the last hour. Please try again later.',
        limit_global: 'Site Check has reached its daily limit. Please come back tomorrow.', turnstile_required: 'Please confirm you are human and try again.', turnstile_failed: 'The human check failed. Please try again.',
        disabled: 'Site Check is paused right now.', origin: 'Request blocked.', network: 'No connection to Site Check. Please check your internet.', internal: 'Something went wrong. Please try again.'
      }
    },
    de: {
      skip: 'Zur Prüfung springen', brandSub: 'Explorer-Tool', eyebrow: 'Explorer-Tool · Website-Check', h1a: 'Website prüfen,', h1b: 'bevor du ihr vertraust.',
      lead: 'Warnzeichen für gefälschte Seiten, HTTPS, Sicherheits-Header, veralteter Code, DNS und Tempo – in einer passiven Prüfung. Wir laden die öffentliche Seite einmal, wie ein normaler Besucher. Keine Angriffe, keine Scans.',
      label: 'Adresse der Website', go: 'Prüfen', hint: 'Geladen wird nur die Startseite. Ergebnisse bleiben 10 Minuten zwischengespeichert.', try: 'Beispiele:',
      loading: 'Prüfe', step1: 'Adresse und DNS prüfen', step2: 'Startseite einmal laden', step3: 'Zertifikat in öffentlichen Logs nachschlagen', step4: 'Header, Code und Formulare lesen', step5: 'Bericht zusammenstellen',
      whatH: 'Was wir prüfen', f1h: 'Warnzeichen', f1p: 'Öffentliche Warnliste (CERT Polska), ähnliche Namen wie bekannte Marken, sehr junge Domains, Felder für Wiederherstellungswörter, falsche Login-Fenster.', f1pG: 'Google Safe Browsing, öffentliche Warnliste (CERT Polska), ähnliche Namen wie bekannte Marken, sehr junge Domains, Felder für Wiederherstellungswörter, falsche Login-Fenster.',
      f2h: 'HTTPS & Zertifikat', f2p: 'Verschlüsselung, Umleitung auf HTTPS, Laufzeit des Zertifikats aus öffentlichen CT-Logs, HSTS, gemischte Inhalte.',
      f3h: 'Sicherheits-Header', f3p: 'Content Security Policy, Schutz vor Clickjacking, nosniff, Referrer- und Permissions-Policy, Cookies.',
      f4h: 'Code & Bibliotheken', f4p: 'Veraltete JavaScript-Bibliotheken mit bekannten Lücken, Skripte von fremden Servern ohne Integritätsprüfung.',
      f5h: 'DNS & E-Mail', f5p: 'DNSSEC, CAA, IPv6, SPF und DMARC gegen gefälschte E-Mails im Namen der Seite.',
      f6h: 'Tempo', f6p: 'Antwortzeit, Seitengröße, Komprimierung und Umleitungen – gemessen von unserem Server.',
      fairH: 'Fair und privat', fair1: 'Nur passiv: ein Seitenaufruf plus robots.txt und security.txt – keine Port-Scans, keine Angriffe, keine Logins.',
      fair2: 'Datenschutz: Wir speichern weder deine IP-Adresse noch die geprüften Adressen oder deine Ergebnisse. Für das Tageslimit nutzen wir einen gesalzenen Fingerabdruck, der jeden Tag gelöscht wird. Ein Bericht liegt 10 Minuten in einem kurzen Zwischenspeicher, verknüpft nur mit der geprüften Adresse, nie mit dir.',
      fair3: 'Schutz vor Missbrauch: Cloudflare Turnstile, ein Tageslimit pro Besucher und ein Limit pro geprüfter Seite.',
      fair4: 'Für die Antwort geht nur der Domainname (nie deine Daten) an Cloudflare DNS, SSLMate Cert Spotter (Zertifikate) und rdap.org (Alter der Domain). Die öffentliche Warnliste von CERT Polska laden wir als Ganzes; die geprüfte Adresse geht nie dorthin.',
      fair4g: 'Die geprüfte Adresse ohne ihren Abfrage-Teil geht an Google Safe Browsing.',
      gsbNote: 'Zu Google Safe Browsing: Google bemüht sich um möglichst genaue und aktuelle Informationen über unsichere Webseiten. Google kann aber nicht garantieren, dass diese Informationen vollständig und fehlerfrei sind: Manche riskanten Seiten werden eventuell nicht erkannt, und manche sicheren Seiten werden eventuell irrtümlich gemeldet.',
      disc: 'Wichtig: Kallubi Site Check sagt nie, dass eine Seite „sicher“ ist. „Keine Warnzeichen gefunden“ heißt nur, dass unsere automatischen, passiven Prüfungen in diesem Moment nichts gefunden haben. Betrüger ändern Seiten schnell. Gib nie Wiederherstellungswörter oder private Schlüssel auf einer Website ein. Keine Haftung für Entscheidungen auf Grundlage dieses Berichts.',
      footNote: 'Passive Prüfungen · keine IP-Speicherung · Teil des Kallubi-BSV-Ökosystems', privacy: 'Datenschutz', legal: 'Rechtliches',
      quota: function (r, l) { return 'Heute noch ' + r + ' von ' + l + ' Prüfungen'; },
      vNone: 'Keine Warnzeichen gefunden', vNotice: 'Bitte genau hinschauen', vWarn: 'Warnzeichen gefunden',
      vNoneSub: 'Unsere passiven Prüfungen haben gerade nichts Verdächtiges gefunden. Eine Garantie ist das nicht.', vNoticeSub: 'Einige Punkte solltest du dir ansehen, bevor du Daten eingibst.', vWarnSub: 'Vorsicht. Gib hier keine Passwörter, Wiederherstellungswörter oder Zahlungsdaten ein.',
      grade: 'Technik-Note', score: function (s) { return s + ' / 100'; }, final: 'Geprüfte Seite', status: 'HTTP-Status', when: 'Geprüft', took: 'Dauer', cached: 'aus dem Zwischenspeicher (in den letzten 10 Min. geprüft)', redirects: 'Umleitungen',
      nFail: function (n) { return n + ' ernst'; }, nWarn: function (n) { return n + ' verbesserbar'; }, nPass: function (n) { return n + ' in Ordnung'; }, nInfo: function (n) { return n + ' Hinweise'; },
      copy: 'Bericht kopieren', copied: 'Kopiert ✓', again: 'Neue Prüfung', json: 'JSON herunterladen', recheck: 'Nochmal prüfen',
      why: 'Warum wichtig', fix: 'Für Betreiber',
      gradeNote: 'Die Technik-Note bewertet den technischen Aufbau (HTTPS, Header, Code). Sie sagt nichts darüber, ob der Betreiber ehrlich ist – dafür sind die Warnzeichen da.',
      perfNote: 'Das Tempo wird einmal vom Prüfserver gemessen, nicht von deinem Gerät.',
      cats: { signs: 'Warnzeichen', tls: 'HTTPS & Zertifikat', headers: 'Sicherheits-Header', content: 'Code & Inhalte', files: 'Öffentliche Dateien', dns: 'DNS & E-Mail', perf: 'Tempo' },
      st: { pass: 'In Ordnung', warn: 'Verbesserbar', fail: 'Ernst', info: 'Hinweis' },
      errs: {
        url_empty: 'Bitte gib eine Website-Adresse ein, z. B. example.com.', url_invalid: 'Das sieht nicht wie eine Website-Adresse aus.', url_too_long: 'Die Adresse ist zu lang.',
        scheme_not_allowed: 'Geprüft werden nur Adressen mit http:// oder https://.', credentials_not_allowed: 'Adressen mit Benutzername oder Passwort sind nicht erlaubt.',
        port_not_allowed: 'Geprüft werden nur die normalen Web-Ports (kein :8080 usw.).', host_invalid: 'Dieser Domainname ist ungültig.', ip_not_allowed: 'Bitte gib einen Domainnamen ein, keine IP-Adresse.',
        host_not_public: 'Diese Adresse zeigt in ein privates oder internes Netz. Geprüft werden nur öffentliche Websites.', host_self: 'Site Check prüft sich nicht selbst.',
        dns_failed: 'Der Namensdienst hat nicht geantwortet. Bitte gleich nochmal versuchen.', dns_nxdomain: 'Diese Domain gibt es nicht.', dns_no_address: 'Diese Domain hat keine Server-Adresse.',
        fetch_failed: 'Die Website hat nicht geantwortet.', fetch_timeout: 'Die Website hat zu lange gebraucht.', tls_error: 'Die sichere Verbindung ist fehlgeschlagen (Zertifikatsproblem).',
        bad_redirect: 'Die Website leitet auf eine Adresse um, der wir nicht folgen.', too_many_redirects: 'Zu viele Umleitungen.', check_timeout: 'Die Prüfung hat zu lange gedauert. Bitte später nochmal.',
        limit_visitor: 'Du hast heute alle Prüfungen verbraucht. Morgen geht es weiter.', limit_host: 'Diese Website wurde in der letzten Stunde sehr oft geprüft. Bitte später nochmal.',
        limit_global: 'Site Check hat sein Tageslimit erreicht. Morgen geht es weiter.', turnstile_required: 'Bitte bestätige, dass du ein Mensch bist, und versuche es nochmal.', turnstile_failed: 'Die Mensch-Prüfung ist fehlgeschlagen. Bitte nochmal versuchen.',
        disabled: 'Site Check ist gerade pausiert.', origin: 'Anfrage blockiert.', network: 'Keine Verbindung zu Site Check. Bitte Internet prüfen.', internal: 'Etwas ist schiefgelaufen. Bitte nochmal versuchen.'
      }
    }
  };

  /* Language-appropriate quotation marks: DE „…“, EN “…”. */
  function quote(x, L) { return L === 'de' ? '\u201E' + x + '\u201C' : '\u201C' + x + '\u201D'; }

  /* Item texts: t = title, s = { status: detail }, w = why it matters, f = tip for the owner. d = report data. */
  function mlist(d, L) {
    return (d.matches || []).map(function (m) {
      var o = C(m.official), b = quote(esc(m.brand), L);
      if (L === 'de') return { homoglyph: 'nutzt verwechselbare Buchstaben von ' + o, typo: 'ist nur einen Tippfehler von ' + o + ' entfernt', subdomain: 'stellt ' + b + ' vor eine fremde Domain (offiziell: ' + o + ')',
        other_tld: 'nutzt den Namen von ' + o + ', aber mit anderer Endung', contains: 'enthält den Markennamen ' + b + ' (offizielle Seite: ' + o + ')' }[m.kind];
      return { homoglyph: 'uses look-alike letters of ' + o, typo: 'is just one typo away from ' + o, subdomain: 'puts ' + b + ' in front of another domain (official: ' + o + ')',
        other_tld: 'uses the name of ' + o + ' with a different ending', contains: 'contains the brand name ' + b + ' (official site: ' + o + ')' }[m.kind];
    }).join('; ');
  }

  /* Google Safe Browsing texts. Google's rules: qualified wording ("suspected", "may"), learn-more link per threat type,
     the line "Advisory provided by Google" with a link to the advisory, warning only while Google's cache time is valid. */
  var GSB_LINK = { adv: 'https://developers.google.com/safe-browsing/v4/advisory', se: 'https://www.antiphishing.org/', seG: 'https://developers.google.com/search/docs/monitor-debug/security/social-engineering',
    mw: 'https://developers.google.com/search/docs/monitor-debug/security/malware', uws: 'https://www.google.com/about/unwanted-software-policy.html' };
  function ext(href, label) { return '<a href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + esc(label) + '</a>'; }
  function gsbFail(d, L) {
    var t = d.types || [], host = C((last && last.target && (last.target.unicode || last.target.host)) || '');
    var de = L === 'de', out = [];
    if (t.indexOf('SOCIAL_ENGINEERING') >= 0) out.push(de
      ? '<b>Warnung – mutmaßlich betrügerische Seite.</b> Angreifer auf ' + host + ' könnten versuchen, dich zu etwas Gefährlichem zu verleiten, etwa Software zu installieren oder persönliche Daten preiszugeben (z. B. Passwörter, Telefonnummern oder Kreditkarten). Mehr über Social Engineering (Phishing) erfährst du unter ' + ext(GSB_LINK.seG, 'Social Engineering (Phishing und betrügerische Websites)') + ' oder auf ' + ext(GSB_LINK.se, 'www.antiphishing.org') + '.'
      : '<b>Warning – Deceptive site ahead.</b> Attackers on ' + host + ' may trick you into doing something dangerous like installing software or revealing your personal information (for example, passwords, phone numbers, or credit cards). You can find out more about social engineering (phishing) at ' + ext(GSB_LINK.seG, 'Social Engineering (Phishing and Deceptive Sites)') + ' or from ' + ext(GSB_LINK.se, 'www.antiphishing.org') + '.');
    if (t.indexOf('MALWARE') >= 0) out.push(de
      ? '<b>Warnung – der Besuch dieser Website kann deinem Computer schaden.</b> Die Seite enthält möglicherweise Schadcode, der ohne deine Zustimmung auf deinen Computer geladen werden könnte. Mehr über schädliche Inhalte und wie du dich schützt: ' + ext(GSB_LINK.mw, 'Google Search Central') + '.'
      : '<b>Warning – Visiting this web site may harm your computer.</b> This page appears to contain malicious code that could be downloaded to your computer without your consent. You can learn more about harmful web content including viruses and other malicious code and how to protect your computer at ' + ext(GSB_LINK.mw, 'Google Search Central') + '.');
    if (t.indexOf('UNWANTED_SOFTWARE') >= 0) out.push(de
      ? '<b>Warnung – die Seite enthält möglicherweise schädliche Programme.</b> Angreifer könnten versuchen, dich zur Installation von Programmen zu verleiten, die dein Surfen stören (z. B. die Startseite ändern oder zusätzliche Werbung zeigen). Mehr dazu: ' + ext(GSB_LINK.uws, 'Richtlinie zu unerwünschter Software') + '.'
      : '<b>Warning – The site ahead may contain harmful programs.</b> Attackers might attempt to trick you into installing programs that harm your browsing experience (for example, by changing your homepage or showing extra ads on sites you visit). You can learn more about unwanted software at ' + ext(GSB_LINK.uws, 'Unwanted Software Policy') + '.');
    if (t.indexOf('POTENTIALLY_HARMFUL_APPLICATION') >= 0) out.push(de
      ? '<b>Warnung – die Seite enthält möglicherweise Schadsoftware.</b> Angreifer könnten versuchen, gefährliche Apps auf deinem Gerät zu installieren, die deine Daten stehlen oder löschen (z. B. Fotos, Passwörter, Nachrichten und Kreditkarten).'
      : '<b>Warning – The site ahead may contain malware.</b> Attackers might attempt to install dangerous apps on your device that steal or delete your information (for example, photos, passwords, messages, and credit cards).');
    return out.join(' ') + ' <span class="sc-gsb-adv">' + ext(GSB_LINK.adv, de ? 'Advisory provided by Google (Hinweis von Google)' : 'Advisory provided by Google') + '</span>';
  }
  var CERT_LINK = 'https://cert.pl/en/warning-list/';
  function certHits(d) { var h = Array.isArray(d.hits) ? d.hits.slice(0, 5) : []; return h.filter(function (x) { return x && typeof x.entry === 'string' && typeof x.host === 'string'; }); }
  function certTime(d) { try { var t = new Date(d.listed_at); return isNaN(t) ? '' : t.toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' }); } catch (e) { return ''; } }
  function certFail(d, L) {
    var de = L === 'de';
    var parts = certHits(d).map(function (x) {
      return C(x.entry) + (x.entry !== x.host ? (de ? ' (gilt auch für ' + C(x.host) + ')' : ' (also covers ' + C(x.host) + ')') : '');
    });
    if (!parts.length) parts = [de ? 'Diese Adresse' : 'This address'];
    return (de ? '<b>Gemeldet bei CERT Polska.</b> ' + parts.join(', ') + ' steht auf der öffentlichen Warnliste von CERT Polska (gefährliche Seiten, vor allem Phishing und Betrug). Ein Eintrag ist eine Meldung, kein Beweis. Gib hier keine Daten ein.'
               : '<b>Reported to CERT Polska.</b> ' + parts.join(', ') + ' is on the public warning list of CERT Polska (dangerous sites, mostly phishing and fraud). A listing is a report, not proof. Do not enter any data here.') +
      ' <span class="sc-gsb-adv">' + ext(CERT_LINK, de ? 'Quelle: CERT Polska' : 'Source: CERT Polska') + '</span>';
  }
  function gsbValid(d) { return !!(d && d.expires && Date.parse(d.expires) > Date.now()); }
  var GSB_NA = { en: { not_configured: 'Not available right now (not set up yet).', key: 'Not available right now.', quota: 'Not available right now (daily quota reached).', service: 'Google Safe Browsing could not be asked right now.', expired: 'This result is too old. Please run the check again to see a current answer from Google.' },
                 de: { not_configured: 'Gerade nicht verfügbar (noch nicht eingerichtet).', key: 'Gerade nicht verfügbar.', quota: 'Gerade nicht verfügbar (Tageskontingent erreicht).', service: 'Google Safe Browsing konnte gerade nicht gefragt werden.', expired: 'Dieses Ergebnis ist zu alt. Bitte prüfe noch einmal, um eine aktuelle Antwort von Google zu sehen.' } };
  var IT = {
    en: {
      'signs.certpl': { t: 'CERT Polska warning list', s: {
          pass: function (d) { return 'Not on the public warning list of CERT Polska' + (certTime(d) ? ' (list from ' + esc(certTime(d)) + ')' : '') + '. ' + ext(CERT_LINK, 'Source: CERT Polska'); },
          fail: function (d) { return certFail(d, 'en'); },
          info: function () { return 'The CERT Polska warning list could not be loaded right now.'; } },
        w: 'CERT Polska (the national CERT of Poland, run by NASK) publishes a list of domains used for phishing and fraud; many entries are international. We download the whole list and compare on our server, so the address you check is never sent to CERT Polska. Not being listed is no proof of safety. Independent use, no partnership with CERT Polska.' },
      'signs.gsb': { t: 'Google Safe Browsing', s: {
          pass: function () { return 'Google Safe Browsing does not list this address as suspected phishing, malware or unwanted software at the moment.'; },
          fail: function (d) { return gsbValid(d) ? gsbFail(d, 'en') : esc(GSB_NA.en.expired); },
          info: function (d) { return esc(GSB_NA.en[d.unavailable] || GSB_NA.en.service); } },
        w: 'Google keeps lists of suspected phishing, malware and unwanted-software pages; Chrome, Firefox, Safari and Brave use this data for their red warnings. Google works to provide the most accurate and up-to-date information about unsafe web resources. However, Google cannot guarantee that its information is comprehensive and error-free: some risky sites may not be identified, and some safe sites may be identified in error.' },
      'signs.lookalike': { t: 'Look-alike domain', s: {
          pass: function (d) { return d.official ? 'This is an official address of ' + esc(cap(d.official)) + ' (from our list of known brands).' : 'The name does not resemble any brand on our list.' + (d.unicode ? ' Shown as ' + C(d.unicode) + '.' : ''); },
          warn: function (d) { return 'The address ' + mlist(d, 'en') + '. Make sure this really is the official site.'; },
          fail: function (d) { return 'The address ' + mlist(d, 'en') + '. This is a typical trick of fake sites.' + (d.unicode ? ' Real spelling: ' + C(d.unicode) + '.' : ''); } },
        w: 'Scammers register names like "rnetamask" or "kalIubi" that look almost right. Always type important addresses yourself or use a bookmark.' },
      'signs.lookalike_start': { t: 'Start address looks like a brand', s: { warn: function (d) { return 'You entered ' + C(d.host) + ', which ' + mlist(d, 'en') + '.'; } } },
      'signs.redirect_other': { t: 'Redirect to another domain', s: { info: function (d) { return C(d.from) + ' sends you on to ' + C(d.to) + '.'; } }, w: 'Not bad in itself (e.g. after a rename), but check that you end up where you expect.' },
      'signs.age': { t: 'Age of the domain', s: {
          pass: function (d) { return 'Registered on ' + esc(fmtDate(d.date)) + ' (' + esc(years(d.days, 'en')) + ').'; },
          warn: function (d) { return 'Registered only ' + d.days + ' days ago (' + esc(fmtDate(d.date)) + ').'; },
          fail: function (d) { return 'Registered only ' + d.days + ' days ago (' + esc(fmtDate(d.date)) + '). Many fake sites are only days old.'; },
          info: function (d) { return 'The registry for ' + C('.' + d.tld) + ' does not publish the registration date.'; } },
        w: 'Phishing sites are usually very new and disappear after a few weeks. An old domain is no proof of honesty, but a brand-new one deserves extra care.' },
      'signs.freehost': { t: 'Free hosting address', s: { info: function (d) { return 'The site runs on ' + C(d.suffix) + '. Anyone can create a page there in minutes.'; } } },
      'signs.seed': { t: 'Fields for recovery words or keys', s: {
          pass: function (d) { return d.level === 'text_only' ? 'The page mentions recovery words, but has no field to type them in.' : 'No fields asking for recovery words or private keys found.'; },
          warn: function () { return 'The page talks about recovery words and has a large text field. Never type your words there.'; },
          fail: function (d) { return d.numbered >= 12 ? 'The page has ' + d.numbered + ' numbered word fields – like a form for recovery words.' : 'A form field asks for recovery words or a private key.'; } },
        w: 'No real wallet, exchange or support team ever asks for your recovery words on a website. Whoever has them has your coins.', f: 'Static HTML only – forms built later by JavaScript are not visible to this check.' },
      'signs.bitb': { t: 'Fake login window', s: {
          pass: function () { return 'No signs of a fake browser window ("browser in the browser").'; },
          warn: function (d) { return 'The page draws something that looks like a browser window' + (d.fakeUrl ? ' with the address ' + C(d.fakeUrl) : '') + (d.password ? ' and has a password field' : '') + '.'; } },
        w: 'A trick: a fake pop-up with a real-looking address bar, e.g. "Sign in with Google", that is just part of the page. Real pop-ups can be dragged outside the browser window.' },
      'signs.password': { t: 'Password field', s: {
          pass: function () { return 'Password fields are sent encrypted to the same site.'; },
          warn: function (d) { return 'The password form sends to another domain: ' + (d.foreign || []).map(C).join(', ') + '.'; },
          fail: function () { return 'There is a password field on a page without HTTPS – passwords would travel unencrypted.'; } } },
      'tls.https': { t: 'HTTPS encryption', s: {
          pass: function () { return 'The page loads over an encrypted HTTPS connection.'; },
          fail: function (d) { return d.tlsError ? 'HTTPS does not work here; the page only loads without encryption.' : 'The page loads without encryption (http://).'; } },
        w: 'Without HTTPS anyone on the network (e.g. public Wi-Fi) can read or change what you see and send.', f: 'Free certificates: Let\'s Encrypt or Cloudflare.' },
      'tls.redirect': { t: 'Redirect from http:// to https://', s: {
          pass: function () { return 'Visitors who type http:// are sent to the secure version.'; },
          warn: function (d) { return 'The http:// version does not redirect to HTTPS (status ' + esc(d.status) + ').'; },
          info: function (d) { return d.sameZone ? 'Not measurable from our server: this site runs in the same Cloudflare zone as Site Check, and Cloudflare skips its edge rules for our own request.' : 'The http:// version did not answer or could not be checked.'; } }, f: 'Redirect all http:// requests with 301 to https://.' },
      'tls.cert': { t: 'Certificate lifetime', s: {
          pass: function (d) { return 'Newest public certificate valid until ' + esc(fmtDate(d.until)) + ' (' + d.days + ' days)' + (d.issuer ? ', issued by ' + esc(d.issuer) : '') + '.'; },
          warn: function (d) { return 'The newest public certificate expires in ' + d.days + ' days (' + esc(fmtDate(d.until)) + ').'; },
          fail: function (d) { return 'The newest public certificate expired on ' + esc(fmtDate(d.until)) + '.'; },
          info: function () { return 'No matching certificate found in the public CT logs right now (service busy or a private certificate).'; } },
        w: 'Taken from public Certificate Transparency logs (newest certificate for this name). A browser warning appears when the certificate expires.', f: 'Use automatic renewal (ACME).' },
      'tls.hsts': { t: 'HSTS (always HTTPS)', s: {
          pass: function (d) { return 'Browsers remember to use HTTPS for ' + d.days + ' days' + (d.includeSubDomains ? ', including subdomains' : '') + (d.preload ? ', preload' : '') + '.'; },
          warn: function (d) { return d.missing ? 'No HSTS header. Browsers may still try http:// first.' : 'HSTS is set, but only for ' + d.days + ' days (6 months or more is recommended).'; },
          info: function () { return 'Not applicable without HTTPS.'; } },
        w: 'HSTS stops attackers from forcing a browser back to unencrypted http://.', f: 'Strict-Transport-Security: max-age=31536000' },
      'tls.mixed': { t: 'Mixed content', s: {
          pass: function () { return 'All scripts, styles and images load over HTTPS.'; },
          warn: function (d) { return d.passiveCount + ' image/media file(s) load over http://, e.g. ' + C(d.passive[0]) + '.'; },
          fail: function (d) { return d.activeCount + ' script(s), style(s) or frame(s) load over http://, e.g. ' + C(d.active[0]) + '.'; } },
        w: 'Unencrypted parts of an HTTPS page can be swapped by an attacker – for scripts that means taking over the page.' },
      'hdr.csp': { t: 'Content Security Policy', s: {
          pass: function (d) { return 'A solid policy limits where scripts may come from.' + (d.issues && d.issues.length ? ' Small gaps: ' + d.issues.map(cspIssue('en')).join(', ') + '.' : ''); },
          warn: function (d) { return d.missing ? (d.reportOnly ? 'Only a report-only policy is set – it does not block anything yet.' : 'No Content Security Policy.') : 'Policy present, but weak: ' + d.issues.map(cspIssue('en')).join(', ') + '.'; } },
        w: 'A CSP is the strongest browser protection against injected scripts (XSS) that could steal logins or swap payment addresses.', f: "Start with default-src 'self'; object-src 'none'; base-uri 'none' and use nonces instead of 'unsafe-inline'." },
      'hdr.frame': { t: 'Clickjacking protection', s: {
          pass: function (d) { return 'The page cannot be hidden inside other sites (' + C(d.frameAncestors ? 'frame-ancestors ' + d.frameAncestors : 'X-Frame-Options: ' + d.xfo) + ').'; },
          warn: function () { return 'Other sites could embed this page invisibly and trick clicks.'; } }, f: "CSP frame-ancestors 'none' (or X-Frame-Options: DENY)." },
      'hdr.xcto': { t: 'X-Content-Type-Options', s: { pass: function () { return 'nosniff is set.'; }, warn: function () { return 'nosniff is missing – browsers may guess file types.'; } }, f: 'X-Content-Type-Options: nosniff' },
      'hdr.referrer': { t: 'Referrer-Policy', s: { pass: function (d) { return 'Set to ' + C(d.value) + '.'; }, warn: function (d) { return C(d.value) + ' sends full addresses to other sites.'; }, info: function () { return 'Not set – modern browsers use a safe default.'; } }, f: 'Referrer-Policy: strict-origin-when-cross-origin' },
      'hdr.permissions': { t: 'Permissions-Policy', s: { pass: function () { return 'Camera, microphone and similar features are restricted.'; }, info: function () { return 'Not set (optional extra protection).'; } } },
      'hdr.disclosure': { t: 'Server software shown', s: {
          pass: function () { return 'The server does not reveal software versions.'; },
          warn: function (d) { return 'Versions are visible: ' + d.leaks.map(C).join(', ') + '.'; },
          info: function (d) { return 'Software named without version: ' + d.leaks.map(C).join(', ') + '.'; } },
        w: 'Version numbers help attackers look up known flaws.', f: 'Hide versions (e.g. ServerTokens Prod, expose_php = Off).' },
      'hdr.cookies': { t: 'Cookies', s: {
          pass: function (d) { return d.count + ' cookie(s), all with Secure, HttpOnly and SameSite.'; },
          warn: function (d) { return 'Cookie(s) without the Secure flag: ' + d.bad.map(function (b) { return C(b.name) + ' (' + b.miss.join(', ') + ')'; }).join(', ') + '.'; },
          info: function (d) { return d.count ? 'Some cookies lack flags: ' + d.bad.map(function (b) { return C(b.name) + ' (' + b.miss.join(', ') + ')'; }).join(', ') + '.' : 'The start page sets no cookies.'; } } },
      'cnt.limited': { t: 'Content check limited', s: { info: function (d) { return 'The site answered with status ' + esc(d.status) + (d.type ? ' (' + esc(d.type) + ')' : '') + ', e.g. because of bot protection. Code checks may be incomplete.'; } } },
      'cnt.libs': { t: 'JavaScript libraries', s: {
          pass: function (d) { return 'Detected and up to date: ' + d.libs.map(function (l) { return esc(l.name) + ' ' + esc(l.version); }).join(', ') + '.'; },
          warn: function (d) { return libText(d, 'en'); }, fail: function (d) { return libText(d, 'en'); },
          info: function () { return 'No well-known library with a visible version found.'; } },
        w: 'Old libraries have public, documented security holes that are easy to exploit.', f: 'Update to the version shown or newer.' },
      'cnt.sri': { t: 'Scripts from other servers', s: {
          pass: function (d) { return d.ext ? 'All ' + d.ext + ' external script(s) carry an integrity check (SRI).' : 'No scripts are loaded from other servers.'; },
          info: function (d) { return d.missing + ' of ' + d.ext + ' external script(s) without integrity check, from ' + d.hosts.map(C).join(', ') + '.'; } },
        w: 'If one of those servers is hacked, its script runs with full rights on this page. Common for analytics and widgets.' },
      'cnt.generator': { t: 'CMS version visible', s: { pass: function (d) { return d.value ? 'Generator: ' + C(d.value) + ' (no version).' : 'No CMS version is shown.'; }, warn: function (d) { return 'The page shows ' + C(d.value) + '.'; } }, f: 'Remove the generator meta tag and keep the CMS updated.' },
      'cnt.forms': { t: 'Forms', s: { pass: function (d) { return d.forms ? d.forms + ' form(s), all sent over HTTPS.' : 'No forms on the start page.'; }, fail: function (d) { return 'A form sends data unencrypted to ' + C(d.http[0]) + '.'; } } },
      'files.securitytxt': { t: 'security.txt', s: { pass: function () { return 'Contact for security reports published (/.well-known/security.txt).'; }, warn: function () { return 'security.txt is expired.'; }, info: function () { return 'No security.txt – researchers do not know whom to tell about problems.'; } }, f: 'See securitytxt.org.' },
      'files.robots': { t: 'robots.txt', s: { info: function (d) { return d.found ? 'Present' + (d.sitemap ? ', with sitemap.' : '.') : 'Not present (optional).'; } } },
      'files.exposed': { t: 'Exposed internal files', s: { pass: function () { return 'No public .git or .env file found.'; }, fail: function (d) { return 'Publicly readable: ' + d.exposed.map(C).join(', ') + '.'; } } },
      'dns.dnssec': { t: 'DNSSEC', s: { pass: function () { return 'DNS answers are signed.'; }, info: function () { return 'Not signed (still common, optional extra protection).'; } } },
      'dns.caa': { t: 'CAA record', s: { pass: function (d) { return 'Only selected certificate authorities may issue certificates (' + d.count + ' entries).'; }, info: function () { return 'No CAA record – any certificate authority may issue certificates.'; } } },
      'dns.ipv6': { t: 'IPv6', s: { pass: function () { return 'Reachable over IPv6.'; }, info: function () { return 'No IPv6 address.'; } } },
      'dns.email': { t: 'E-mail protection (SPF/DMARC)', s: {
          pass: function (d) { return (d.mx ? 'Mail domain with ' : '') + [d.spf ? 'SPF' : null, d.dmarc ? 'DMARC' + (d.policy ? ' (' + d.policy + ')' : '') : null].filter(Boolean).join(' and ') + '.'; },
          warn: function (d) { return 'The domain receives e-mail but lacks ' + [d.spf ? null : 'SPF', d.dmarc ? null : 'DMARC'].filter(Boolean).join(' and ') + ' – fake e-mails in its name are easier.'; },
          info: function () { return 'No e-mail setup found for this domain.'; } } },
      'perf.ttfb': { t: 'Response time', s: { pass: function (d) { return d.ms + ' ms until the first byte.'; }, warn: function (d) { return d.ms + ' ms until the first byte – a bit slow.'; }, fail: function (d) { return d.ms + ' ms until the first byte – slow.'; } } },
      'perf.size': { t: 'Page size (HTML)', s: { pass: function (d) { return d.kb + ' KB.'; }, warn: function (d) { return d.kb + ' KB – quite large.'; }, fail: function (d) { return d.kb + ' KB' + (d.truncated ? '+' : '') + ' – very large.'; } } },
      'perf.compression': { t: 'Compression', s: { pass: function (d) { return C(d.encoding) + ' is used.'; }, warn: function () { return 'The page is sent without compression.'; }, info: function (d) { return d.sameZone ? 'Not measurable from our server: in the same Cloudflare zone, Cloudflare compresses only for visitors, not for our own request.' : 'Not compressed (page is tiny).'; } } },
      'perf.redirects': { t: 'Redirects', s: { pass: function (d) { return d.count ? d.count + ' redirect.' : 'No redirect.'; }, warn: function (d) { return d.count + ' redirects before the page – each one costs time.'; } } },
      'perf.resources': { t: 'Files on the page', s: { info: function (d) { return d.scripts + ' scripts, ' + d.styles + ' stylesheets, ' + d.images + ' images, ' + d.iframes + ' frames.'; }, warn: function (d) { return 'Many files: ' + d.scripts + ' scripts, ' + d.styles + ' stylesheets.'; } } },
      'perf.cache': { t: 'Caching', s: { info: function (d) { return d.value ? 'Cache-Control: ' + C(d.value) : 'No Cache-Control header.'; } } }
    }
  };
  /* German item texts */
  IT.de = {
    'signs.certpl': { t: 'Warnliste von CERT Polska', s: {
        pass: function (d) { return 'Steht nicht auf der öffentlichen Warnliste von CERT Polska' + (certTime(d) ? ' (Liste vom ' + esc(certTime(d)) + ')' : '') + '. ' + ext(CERT_LINK, 'Quelle: CERT Polska'); },
        fail: function (d) { return certFail(d, 'de'); },
        info: function () { return 'Die Warnliste von CERT Polska ließ sich gerade nicht laden.'; } },
      w: 'CERT Polska (das nationale CERT Polens, betrieben von NASK) veröffentlicht eine Liste von Domains für Phishing und Betrug; viele Einträge sind international. Wir laden die ganze Liste und vergleichen auf unserem Server. Die geprüfte Adresse geht also nie an CERT Polska. Nicht gelistet zu sein ist kein Beweis für Sicherheit. Unabhängige Nutzung, keine Partnerschaft mit CERT Polska.' },
    'signs.gsb': { t: 'Google Safe Browsing', s: {
        pass: function () { return 'Google Safe Browsing führt diese Adresse im Moment nicht als mutmaßliches Phishing, Schadsoftware oder unerwünschte Software.'; },
        fail: function (d) { return gsbValid(d) ? gsbFail(d, 'de') : esc(GSB_NA.de.expired); },
        info: function (d) { return esc(GSB_NA.de[d.unavailable] || GSB_NA.de.service); } },
      w: 'Google führt Listen mit mutmaßlichen Phishing-, Schadsoftware- und Unerwünschte-Software-Seiten; Chrome, Firefox, Safari und Brave nutzen diese Daten für ihre roten Warnungen. Google bemüht sich um möglichst genaue und aktuelle Informationen über unsichere Webseiten. Google kann aber nicht garantieren, dass diese Informationen vollständig und fehlerfrei sind: Manche riskanten Seiten werden eventuell nicht erkannt, und manche sicheren Seiten werden eventuell irrtümlich gemeldet.' },
    'signs.lookalike': { t: 'Ähnliche Domain', s: {
        pass: function (d) { return d.official ? 'Das ist eine offizielle Adresse von ' + esc(cap(d.official)) + ' (laut unserer Liste bekannter Marken).' : 'Der Name ähnelt keiner Marke auf unserer Liste.' + (d.unicode ? ' Angezeigt als ' + C(d.unicode) + '.' : ''); },
        warn: function (d) { return 'Die Adresse ' + mlist(d, 'de') + '. Prüfe, ob das wirklich die offizielle Seite ist.'; },
        fail: function (d) { return 'Die Adresse ' + mlist(d, 'de') + '. Das ist ein typischer Trick gefälschter Seiten.' + (d.unicode ? ' Echte Schreibweise: ' + C(d.unicode) + '.' : ''); } },
      w: 'Betrüger registrieren Namen wie „rnetamask“ oder „kalIubi“, die fast richtig aussehen. Wichtige Adressen immer selbst eintippen oder ein Lesezeichen nutzen.' },
    'signs.lookalike_start': { t: 'Start-Adresse ähnelt einer Marke', s: { warn: function (d) { return 'Du hast ' + C(d.host) + ' eingegeben; die Adresse ' + mlist(d, 'de') + '.'; } } },
    'signs.redirect_other': { t: 'Umleitung auf andere Domain', s: { info: function (d) { return C(d.from) + ' leitet weiter auf ' + C(d.to) + '.'; } }, w: 'Für sich nicht schlimm (z. B. nach einer Umbenennung), aber prüfe, ob du dort landest, wo du hinwillst.' },
    'signs.age': { t: 'Alter der Domain', s: {
        pass: function (d) { return 'Registriert am ' + esc(fmtDate(d.date)) + ' (' + esc(years(d.days, 'de')) + ').'; },
        warn: function (d) { return 'Erst vor ' + d.days + ' Tagen registriert (' + esc(fmtDate(d.date)) + ').'; },
        fail: function (d) { return 'Erst vor ' + d.days + ' Tagen registriert (' + esc(fmtDate(d.date)) + '). Viele Fake-Seiten sind nur wenige Tage alt.'; },
        info: function (d) { return 'Die Registry für ' + C('.' + d.tld) + ' veröffentlicht das Registrierungsdatum nicht.'; } },
      w: 'Phishing-Seiten sind meist ganz neu und nach ein paar Wochen wieder weg. Eine alte Domain beweist keine Ehrlichkeit, eine brandneue verdient aber besondere Vorsicht.' },
    'signs.freehost': { t: 'Kostenlose Hosting-Adresse', s: { info: function (d) { return 'Die Seite läuft auf ' + C(d.suffix) + '. Dort kann jeder in Minuten eine Seite anlegen.'; } } },
    'signs.seed': { t: 'Felder für Wiederherstellungswörter oder Schlüssel', s: {
        pass: function (d) { return d.level === 'text_only' ? 'Die Seite erwähnt Wiederherstellungswörter, hat aber kein Feld zum Eintippen.' : 'Keine Felder gefunden, die nach Wiederherstellungswörtern oder privaten Schlüsseln fragen.'; },
        warn: function () { return 'Die Seite spricht von Wiederherstellungswörtern und hat ein großes Textfeld. Tippe deine Wörter dort nie ein.'; },
        fail: function (d) { return d.numbered >= 12 ? 'Die Seite hat ' + d.numbered + ' nummerierte Wortfelder – wie ein Formular für Wiederherstellungswörter.' : 'Ein Formularfeld fragt nach Wiederherstellungswörtern oder einem privaten Schlüssel.'; } },
      w: 'Keine echte Wallet, keine Börse und kein Support fragt jemals auf einer Website nach deinen Wiederherstellungswörtern. Wer sie hat, hat deine Coins.', f: 'Nur statisches HTML – Formulare, die erst per JavaScript entstehen, sieht diese Prüfung nicht.' },
    'signs.bitb': { t: 'Falsches Login-Fenster', s: {
        pass: function () { return 'Keine Anzeichen für ein nachgemachtes Browserfenster („Browser im Browser“).'; },
        warn: function (d) { return 'Die Seite zeichnet etwas, das wie ein Browserfenster aussieht' + (d.fakeUrl ? ', mit der Adresse ' + C(d.fakeUrl) : '') + (d.password ? ', und hat ein Passwortfeld' : '') + '.'; } },
      w: 'Ein Trick: ein falsches Pop-up mit echt wirkender Adresszeile, z. B. „Mit Google anmelden“, das nur Teil der Seite ist. Echte Pop-ups lassen sich aus dem Browserfenster herausziehen.' },
    'signs.password': { t: 'Passwortfeld', s: {
        pass: function () { return 'Passwortfelder werden verschlüsselt an dieselbe Seite geschickt.'; },
        warn: function (d) { return 'Das Passwort-Formular sendet an eine andere Domain: ' + (d.foreign || []).map(C).join(', ') + '.'; },
        fail: function () { return 'Auf einer Seite ohne HTTPS gibt es ein Passwortfeld – Passwörter gingen unverschlüsselt durchs Netz.'; } } },
    'tls.https': { t: 'HTTPS-Verschlüsselung', s: {
        pass: function () { return 'Die Seite lädt über eine verschlüsselte HTTPS-Verbindung.'; },
        fail: function (d) { return d.tlsError ? 'HTTPS funktioniert hier nicht; die Seite lädt nur unverschlüsselt.' : 'Die Seite lädt unverschlüsselt (http://).'; } },
      w: 'Ohne HTTPS kann jeder im Netz (z. B. im öffentlichen WLAN) mitlesen oder verändern, was du siehst und sendest.', f: 'Kostenlose Zertifikate: Let’s Encrypt oder Cloudflare.' },
    'tls.redirect': { t: 'Umleitung von http:// auf https://', s: {
        pass: function () { return 'Wer http:// eintippt, landet auf der sicheren Version.'; },
        warn: function (d) { return 'Die http://-Version leitet nicht auf HTTPS um (Status ' + esc(d.status) + ').'; },
        info: function (d) { return d.sameZone ? 'Von unserem Server aus nicht messbar: Die Seite liegt in derselben Cloudflare-Zone wie Site Check, und Cloudflare überspringt dabei seine Regeln am Rand des Netzes.' : 'Die http://-Version hat nicht geantwortet oder ließ sich nicht prüfen.'; } }, f: 'Alle http://-Aufrufe mit 301 auf https:// umleiten.' },
    'tls.cert': { t: 'Laufzeit des Zertifikats', s: {
        pass: function (d) { return 'Neuestes öffentliches Zertifikat gültig bis ' + esc(fmtDate(d.until)) + ' (' + d.days + ' Tage)' + (d.issuer ? ', ausgestellt von ' + esc(d.issuer) : '') + '.'; },
        warn: function (d) { return 'Das neueste öffentliche Zertifikat läuft in ' + d.days + ' Tagen ab (' + esc(fmtDate(d.until)) + ').'; },
        fail: function (d) { return 'Das neueste öffentliche Zertifikat ist am ' + esc(fmtDate(d.until)) + ' abgelaufen.'; },
        info: function () { return 'Gerade kein passendes Zertifikat in den öffentlichen CT-Logs gefunden (Dienst ausgelastet oder privates Zertifikat).'; } },
      w: 'Aus den öffentlichen Certificate-Transparency-Logs (neuestes Zertifikat für diesen Namen). Läuft das Zertifikat ab, zeigt der Browser eine Warnung.', f: 'Automatische Verlängerung (ACME) nutzen.' },
    'tls.hsts': { t: 'HSTS (immer HTTPS)', s: {
        pass: function (d) { return 'Browser merken sich ' + d.days + ' Tage lang, nur HTTPS zu nutzen' + (d.includeSubDomains ? ', auch für Subdomains' : '') + (d.preload ? ', Preload' : '') + '.'; },
        warn: function (d) { return d.missing ? 'Kein HSTS-Header. Browser versuchen eventuell zuerst http://.' : 'HSTS ist gesetzt, aber nur für ' + d.days + ' Tage (empfohlen: 6 Monate oder mehr).'; },
        info: function () { return 'Ohne HTTPS nicht anwendbar.'; } },
      w: 'HSTS verhindert, dass Angreifer einen Browser auf unverschlüsseltes http:// zurückzwingen.', f: 'Strict-Transport-Security: max-age=31536000' },
    'tls.mixed': { t: 'Gemischte Inhalte', s: {
        pass: function () { return 'Alle Skripte, Styles und Bilder laden über HTTPS.'; },
        warn: function (d) { return d.passiveCount + ' Bild-/Mediendatei(en) laden über http://, z. B. ' + C(d.passive[0]) + '.'; },
        fail: function (d) { return d.activeCount + ' Skript(e), Style(s) oder Frame(s) laden über http://, z. B. ' + C(d.active[0]) + '.'; } },
      w: 'Unverschlüsselte Teile einer HTTPS-Seite kann ein Angreifer austauschen – bei Skripten heißt das: Er übernimmt die Seite.' },
    'hdr.csp': { t: 'Content Security Policy', s: {
        pass: function (d) { return 'Eine solide Richtlinie begrenzt, woher Skripte kommen dürfen.' + (d.issues && d.issues.length ? ' Kleine Lücken: ' + d.issues.map(cspIssue('de')).join(', ') + '.' : ''); },
        warn: function (d) { return d.missing ? (d.reportOnly ? 'Nur eine Report-Only-Richtlinie – sie blockiert noch nichts.' : 'Keine Content Security Policy.') : 'Richtlinie vorhanden, aber schwach: ' + d.issues.map(cspIssue('de')).join(', ') + '.'; } },
      w: 'Eine CSP ist der stärkste Browserschutz gegen eingeschleuste Skripte (XSS), die Logins stehlen oder Zahlungsadressen austauschen könnten.', f: "Starte mit default-src 'self'; object-src 'none'; base-uri 'none' und nutze Nonces statt 'unsafe-inline'." },
    'hdr.frame': { t: 'Schutz vor Clickjacking', s: {
        pass: function (d) { return 'Die Seite lässt sich nicht in fremden Seiten verstecken (' + C(d.frameAncestors ? 'frame-ancestors ' + d.frameAncestors : 'X-Frame-Options: ' + d.xfo) + ').'; },
        warn: function () { return 'Fremde Seiten könnten diese Seite unsichtbar einbetten und Klicks erschleichen.'; } }, f: "CSP frame-ancestors 'none' (oder X-Frame-Options: DENY)." },
    'hdr.xcto': { t: 'X-Content-Type-Options', s: { pass: function () { return 'nosniff ist gesetzt.'; }, warn: function () { return 'nosniff fehlt – Browser raten Dateitypen.'; } }, f: 'X-Content-Type-Options: nosniff' },
    'hdr.referrer': { t: 'Referrer-Policy', s: { pass: function (d) { return 'Gesetzt auf ' + C(d.value) + '.'; }, warn: function (d) { return C(d.value) + ' schickt volle Adressen an fremde Seiten.'; }, info: function () { return 'Nicht gesetzt – moderne Browser nutzen einen sicheren Standard.'; } }, f: 'Referrer-Policy: strict-origin-when-cross-origin' },
    'hdr.permissions': { t: 'Permissions-Policy', s: { pass: function () { return 'Kamera, Mikrofon und ähnliche Funktionen sind eingeschränkt.'; }, info: function () { return 'Nicht gesetzt (optionaler Zusatzschutz).'; } } },
    'hdr.disclosure': { t: 'Server-Software sichtbar', s: {
        pass: function () { return 'Der Server verrät keine Software-Versionen.'; },
        warn: function (d) { return 'Versionen sind sichtbar: ' + d.leaks.map(C).join(', ') + '.'; },
        info: function (d) { return 'Software ohne Version genannt: ' + d.leaks.map(C).join(', ') + '.'; } },
      w: 'Versionsnummern helfen Angreifern, bekannte Lücken nachzuschlagen.', f: 'Versionen ausblenden (z. B. ServerTokens Prod, expose_php = Off).' },
    'hdr.cookies': { t: 'Cookies', s: {
        pass: function (d) { return d.count + ' Cookie(s), alle mit Secure, HttpOnly und SameSite.'; },
        warn: function (d) { return 'Cookie(s) ohne Secure-Flag: ' + d.bad.map(function (b) { return C(b.name) + ' (' + b.miss.join(', ') + ')'; }).join(', ') + '.'; },
        info: function (d) { return d.count ? 'Einigen Cookies fehlen Flags: ' + d.bad.map(function (b) { return C(b.name) + ' (' + b.miss.join(', ') + ')'; }).join(', ') + '.' : 'Die Startseite setzt keine Cookies.'; } } },
    'cnt.limited': { t: 'Inhaltsprüfung eingeschränkt', s: { info: function (d) { return 'Die Seite antwortete mit Status ' + esc(d.status) + (d.type ? ' (' + esc(d.type) + ')' : '') + ', z. B. wegen Bot-Schutz. Die Code-Prüfung ist eventuell unvollständig.'; } } },
    'cnt.libs': { t: 'JavaScript-Bibliotheken', s: {
        pass: function (d) { return 'Erkannt und aktuell: ' + d.libs.map(function (l) { return esc(l.name) + ' ' + esc(l.version); }).join(', ') + '.'; },
        warn: function (d) { return libText(d, 'de'); }, fail: function (d) { return libText(d, 'de'); },
        info: function () { return 'Keine bekannte Bibliothek mit sichtbarer Version gefunden.'; } },
      w: 'Alte Bibliotheken haben öffentlich dokumentierte Sicherheitslücken, die leicht auszunutzen sind.', f: 'Auf die genannte oder eine neuere Version aktualisieren.' },
    'cnt.sri': { t: 'Skripte von fremden Servern', s: {
        pass: function (d) { return d.ext ? 'Alle ' + d.ext + ' externen Skripte haben eine Integritätsprüfung (SRI).' : 'Es werden keine Skripte von fremden Servern geladen.'; },
        info: function (d) { return d.missing + ' von ' + d.ext + ' externen Skripten ohne Integritätsprüfung, von ' + d.hosts.map(C).join(', ') + '.'; } },
      w: 'Wird einer dieser Server gehackt, läuft sein Skript mit vollen Rechten auf dieser Seite. Üblich bei Statistik und Widgets.' },
    'cnt.generator': { t: 'CMS-Version sichtbar', s: { pass: function (d) { return d.value ? 'Generator: ' + C(d.value) + ' (ohne Version).' : 'Es wird keine CMS-Version angezeigt.'; }, warn: function (d) { return 'Die Seite zeigt ' + C(d.value) + '.'; } }, f: 'Generator-Meta-Tag entfernen und das CMS aktuell halten.' },
    'cnt.forms': { t: 'Formulare', s: { pass: function (d) { return d.forms ? d.forms + ' Formular(e), alle über HTTPS.' : 'Keine Formulare auf der Startseite.'; }, fail: function (d) { return 'Ein Formular sendet Daten unverschlüsselt an ' + C(d.http[0]) + '.'; } } },
    'files.securitytxt': { t: 'security.txt', s: { pass: function () { return 'Kontakt für Sicherheitsmeldungen veröffentlicht (/.well-known/security.txt).'; }, warn: function () { return 'security.txt ist abgelaufen.'; }, info: function () { return 'Keine security.txt – Forscher wissen nicht, wem sie Probleme melden sollen.'; } }, f: 'Siehe securitytxt.org.' },
    'files.robots': { t: 'robots.txt', s: { info: function (d) { return d.found ? 'Vorhanden' + (d.sitemap ? ', mit Sitemap.' : '.') : 'Nicht vorhanden (optional).'; } } },
    'files.exposed': { t: 'Offen liegende interne Dateien', s: { pass: function () { return 'Keine öffentliche .git- oder .env-Datei gefunden.'; }, fail: function (d) { return 'Öffentlich lesbar: ' + d.exposed.map(C).join(', ') + '.'; } } },
    'dns.dnssec': { t: 'DNSSEC', s: { pass: function () { return 'DNS-Antworten sind signiert.'; }, info: function () { return 'Nicht signiert (noch weit verbreitet, optionaler Zusatzschutz).'; } } },
    'dns.caa': { t: 'CAA-Eintrag', s: { pass: function (d) { return 'Nur ausgewählte Zertifizierungsstellen dürfen Zertifikate ausstellen (' + d.count + ' Einträge).'; }, info: function () { return 'Kein CAA-Eintrag – jede Zertifizierungsstelle darf Zertifikate ausstellen.'; } } },
    'dns.ipv6': { t: 'IPv6', s: { pass: function () { return 'Über IPv6 erreichbar.'; }, info: function () { return 'Keine IPv6-Adresse.'; } } },
    'dns.email': { t: 'E-Mail-Schutz (SPF/DMARC)', s: {
        pass: function (d) { return (d.mx ? 'Mail-Domain mit ' : '') + [d.spf ? 'SPF' : null, d.dmarc ? 'DMARC' + (d.policy ? ' (' + d.policy + ')' : '') : null].filter(Boolean).join(' und ') + '.'; },
        warn: function (d) { return 'Die Domain empfängt E-Mails, aber es fehlt ' + [d.spf ? null : 'SPF', d.dmarc ? null : 'DMARC'].filter(Boolean).join(' und ') + ' – gefälschte E-Mails in ihrem Namen sind leichter.'; },
        info: function () { return 'Für diese Domain ist kein E-Mail-Versand eingerichtet.'; } } },
    'perf.ttfb': { t: 'Antwortzeit', s: { pass: function (d) { return d.ms + ' ms bis zum ersten Byte.'; }, warn: function (d) { return d.ms + ' ms bis zum ersten Byte – etwas langsam.'; }, fail: function (d) { return d.ms + ' ms bis zum ersten Byte – langsam.'; } } },
    'perf.size': { t: 'Seitengröße (HTML)', s: { pass: function (d) { return d.kb + ' KB.'; }, warn: function (d) { return d.kb + ' KB – recht groß.'; }, fail: function (d) { return d.kb + ' KB' + (d.truncated ? '+' : '') + ' – sehr groß.'; } } },
    'perf.compression': { t: 'Komprimierung', s: { pass: function (d) { return C(d.encoding) + ' wird genutzt.'; }, warn: function () { return 'Die Seite wird unkomprimiert geschickt.'; }, info: function (d) { return d.sameZone ? 'Von unserem Server aus nicht messbar: In derselben Cloudflare-Zone komprimiert Cloudflare nur für Besucher, nicht für unsere eigene Anfrage.' : 'Nicht komprimiert (Seite ist winzig).'; } } },
    'perf.redirects': { t: 'Umleitungen', s: { pass: function (d) { return d.count ? d.count + ' Umleitung.' : 'Keine Umleitung.'; }, warn: function (d) { return d.count + ' Umleitungen vor der Seite – jede kostet Zeit.'; } } },
    'perf.resources': { t: 'Dateien auf der Seite', s: { info: function (d) { return d.scripts + ' Skripte, ' + d.styles + ' Stylesheets, ' + d.images + ' Bilder, ' + d.iframes + ' Frames.'; }, warn: function (d) { return 'Viele Dateien: ' + d.scripts + ' Skripte, ' + d.styles + ' Stylesheets.'; } } },
    'perf.cache': { t: 'Caching', s: { info: function (d) { return d.value ? 'Cache-Control: ' + C(d.value) : 'Kein Cache-Control-Header.'; } } }
  };
  function cspIssue(L) {
    var M = { en: { unsafe_inline: "'unsafe-inline' scripts", unsafe_eval: "'unsafe-eval'", wildcard: 'scripts from any server', no_script_src: 'no script rule', no_object_src: 'no object-src', no_base_uri: 'no base-uri' },
              de: { unsafe_inline: "'unsafe-inline'-Skripte", unsafe_eval: "'unsafe-eval'", wildcard: 'Skripte von jedem Server', no_script_src: 'keine Skript-Regel', no_object_src: 'kein object-src', no_base_uri: 'kein base-uri' } };
    return function (k) { return esc(M[L][k] || k); };
  }
  function libText(d, L) {
    var why = { en: { xss: 'XSS flaws', eol: 'no longer maintained', proto: 'prototype pollution', redos: 'ReDoS flaw', rce: 'code execution flaw' }, de: { xss: 'XSS-Lücken', eol: 'wird nicht mehr gepflegt', proto: 'Prototype Pollution', redos: 'ReDoS-Lücke', rce: 'Lücke zur Code-Ausführung' } };
    var bad = d.libs.filter(function (l) { return l.status !== 'pass'; }).map(function (l) {
      return C(l.name + ' ' + l.version) + ' – ' + esc(why[L][l.why] || '') + (l.fixed ? (L === 'de' ? ', behoben ab ' : ', fixed in ') + esc(l.fixed) : '');
    });
    return (L === 'de' ? 'Veraltet: ' : 'Outdated: ') + bad.join('; ') + '.';
  }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function fmtDate(iso) { try { var d = new Date(iso + (iso.length === 10 ? 'T12:00:00Z' : '')); return d.toLocaleDateString(lang === 'de' ? 'de-DE' : 'en-GB', { day: 'numeric', month: 'short', year: 'numeric' }); } catch (e) { return iso; } }
  function years(days, L) { var y = Math.floor(days / 365); if (y >= 1) return L === 'de' ? (y === 1 ? 'über 1 Jahr' : 'über ' + y + ' Jahre') : (y === 1 ? 'over 1 year' : 'over ' + y + ' years'); var m = Math.max(1, Math.floor(days / 30)); return L === 'de' ? m + ' Monate' : m + ' months'; }
  function u(k) { return UI[lang][k]; }

  /* ---------------- language ---------------- */
  function setLang(l, push) {
    lang = l === 'de' ? 'de' : 'en';
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i]').forEach(function (el) { var v = UI[lang][el.getAttribute('data-i')]; if (typeof v === 'string') el.textContent = v; });
    document.querySelectorAll('.sc-lang-btn').forEach(function (b) { b.setAttribute('aria-pressed', String(b.getAttribute('data-lang') === lang)); });
    document.querySelectorAll('[data-href]').forEach(function (a) { var h = a.getAttribute('data-href'); a.href = lang === 'de' ? h + (h.indexOf('?') >= 0 ? '&' : '?') + 'lang=de' : h; });
    document.title = lang === 'de' ? 'Kallubi Site Check · Website prüfen, bevor du ihr vertraust' : 'Kallubi Site Check · Check a website before you trust it';
    try { localStorage.setItem('kallubi-lang', lang); } catch (e) {}
    if (push) { var q = new URLSearchParams(location.search); if (lang === 'de') q.set('lang', 'de'); else q.delete('lang'); history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : '')); }
    paintQuota(); if (last) render(last); if (!$('scErr').classList.contains('hidden') && $('scErr').dataset.code) showErr($('scErr').dataset.code);
  }
  function paintQuota() { var q = $('scQuota'); q.textContent = cfg.remaining != null ? '· ' + u('quota')(cfg.remaining, cfg.limit) : ''; }

  /* ---------------- Turnstile (only when the server has it configured) ---------------- */
  var TS = { loading: null, id: null };
  function tsLoad() {
    if (window.turnstile) return Promise.resolve();
    if (TS.loading) return TS.loading;
    TS.loading = new Promise(function (ok, no) { var s = document.createElement('script'); s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'; s.async = true; s.onload = ok; s.onerror = function () { TS.loading = null; no(new Error('ts')); }; document.head.appendChild(s); });
    return TS.loading;
  }
  function tsToken() {
    if (!cfg.ts) return Promise.resolve('');
    var box = $('scTs');
    return tsLoad().then(function () {
      return new Promise(function (ok) {
        var done = false, tm;
        // the widget callbacks always call the resolver of the CURRENT request (TS.cb)
        TS.cb = function (v) { if (done) return; done = true; clearTimeout(tm); box.classList.add('hidden'); ok(v); };
        box.classList.remove('hidden');
        if (TS.id == null) TS.id = window.turnstile.render(box, { sitekey: cfg.ts, execution: 'execute', appearance: 'interaction-only', action: 'site-check', language: lang, theme: 'dark',
          callback: function (t) { TS.cb && TS.cb(t); }, 'error-callback': function () { TS.cb && TS.cb(''); }, 'expired-callback': function () { TS.cb && TS.cb(''); } });
        else window.turnstile.reset(TS.id);
        window.turnstile.execute(TS.id); tm = setTimeout(function () { TS.cb(''); }, 45000);
      });
    }).catch(function () { box.classList.add('hidden'); return ''; });
  }

  /* ---------------- check flow ---------------- */
  var stepTimer = null;
  function startSteps() {
    var li = $('scSteps').children, i = 0;
    for (var k = 0; k < li.length; k++) li[k].className = '';
    li[0].className = 'on';
    clearInterval(stepTimer);
    stepTimer = setInterval(function () { if (i < li.length - 1) { li[i].className = 'done'; i++; li[i].className = 'on'; } }, 1500);
  }
  function stopSteps() { clearInterval(stepTimer); }
  function showErr(code) { var e = $('scErr'); e.dataset.code = code; e.textContent = (u('errs')[code] || u('errs').internal); e.classList.remove('hidden'); }
  function clearErr() { var e = $('scErr'); e.classList.add('hidden'); e.dataset.code = ''; }
  function hostOf(v) { try { return new URL(/^[a-z]+:\/\//i.test(v) ? v : 'https://' + v).hostname; } catch (e) { return v; } }

  var busy = false;
  function run(value) {
    if (busy) return; value = String(value || '').trim();
    clearErr();
    if (!value) { showErr('url_empty'); $('scUrl').focus(); return; }
    busy = true; $('scGo').disabled = true;
    $('scLoadHost').textContent = hostOf(value);
    $('scLoading').classList.remove('hidden'); $('scResult').classList.add('hidden');
    startSteps();
    tsToken().then(function (tok) {
      if (cfg.ts && !tok) throw { code: 'turnstile_required' };
      return fetch('/api/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: value, ts: tok || undefined }) })
        .catch(function () { throw { code: 'network' }; })
        .then(function (r) { return r.json().catch(function () { return { ok: false, error: 'internal' }; }); });
    }).then(function (j) {
      if (!j || !j.ok) throw { code: (j && j.error) || 'internal' };
      if (typeof j.remaining === 'number') { cfg.remaining = j.remaining; paintQuota(); }
      stopSteps(); $('scLoading').classList.add('hidden');
      j = cleanReport(j); last = j; render(j);
      try { var hd = document.querySelector('.sc-head'); var y = $('scResult').getBoundingClientRect().top + window.pageYOffset - (hd ? hd.offsetHeight : 0) - 12;
        window.scrollTo({ top: Math.max(0, y), behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); $('scResult').focus({ preventScroll: true }); } catch (e) {}
      var q = new URLSearchParams(location.search); q.set('url', j.target.host); history.replaceState(null, '', location.pathname + '?' + q);
    }).catch(function (e) {
      showErr((e && e.code) || 'internal');
    }).then(function () {
      stopSteps(); busy = false; $('scGo').disabled = false; $('scLoading').classList.add('hidden');
    });
  }

  /* ---------------- rendering ---------------- */
  var CAT_ICO = { signs: '⚠', tls: '🔒', headers: '🛡', content: '{ }', files: '📄', dns: '◎', perf: '⚡' };
  var ST_ICO = { pass: '✓', warn: '!', fail: '✕', info: 'i' };
  var ORDER = { fail: 0, warn: 1, pass: 2, info: 2 };   // problems first, the rest keeps its logical order
  function itemText(it) {
    var def = (IT[lang] || IT.en)[it.id] || IT.en[it.id];
    if (!def) return { t: it.id, d: '' };
    var fn = def.s[it.status] || def.s.info || def.s.pass;
    var d = ''; try { d = fn ? fn(it.data || {}) : ''; } catch (e) { d = ''; }
    return { t: def.t, d: d, w: def.w, f: def.f };
  }
  /* Defence in depth: the report comes from our own server, but parts of it describe a hostile page.
     Only known status values and real numbers reach the HTML (all strings are escaped anyway). */
  var STATUS = { pass: 1, warn: 1, fail: 1, info: 1 }, VERDICT = { none: 1, notice: 1, warn: 1 };
  var NUM = { days: 1, ms: 1, kb: 1, count: 1, numbered: 1, fields: 1, scripts: 1, extScripts: 1, styles: 1, images: 1, iframes: 1, forms: 1, inlineScripts: 1, ext: 1, missing: 1, activeCount: 1, passiveCount: 1, status: 1, checked: 1 };
  function cleanReport(rep) {
    if (!rep || typeof rep !== 'object' || !Array.isArray(rep.categories) || !rep.target) throw { code: 'internal' };
    rep.verdict = VERDICT[rep.verdict] ? rep.verdict : 'notice';
    rep.grade = /^[A-F]$/.test(String(rep.grade)) ? rep.grade : '–';
    rep.score = Math.max(0, Math.min(100, Number(rep.score) || 0)); rep.took_ms = Number(rep.took_ms) || 0;
    rep.target.status = Number(rep.target.status) || 0; rep.target.hops = Array.isArray(rep.target.hops) ? rep.target.hops.slice(0, 10) : [];
    rep.categories = rep.categories.filter(function (c) { return c && CAT_ICO[c.id] && Array.isArray(c.items); });
    rep.categories.forEach(function (c) {
      c.items = c.items.filter(function (i) { return i && typeof i.id === 'string'; }).slice(0, 40);
      c.items.forEach(function (i) {
        if (!STATUS[i.status]) i.status = 'info';
        var d = i.data = (i.data && typeof i.data === 'object') ? i.data : {};
        Object.keys(d).forEach(function (k) { if (NUM[k] && typeof d[k] !== 'boolean') d[k] = Number(d[k]) || 0; });
        // a Safe Browsing warning may only be shown while Google's cache time is valid
        if (i.id === 'signs.gsb' && i.status === 'fail' && !gsbValid(d)) i.status = 'info', d.unavailable = 'expired';
      });
    });
    return rep;
  }
  function counts(rep) { var c = { fail: 0, warn: 0, pass: 0, info: 0 }; rep.categories.forEach(function (cat) { cat.items.forEach(function (i) { c[i.status]++; }); }); return c; }
  function render(rep) {
    var v = { none: ['v-none', '✓', u('vNone'), u('vNoneSub')], notice: ['v-notice', '!', u('vNotice'), u('vNoticeSub')], warn: ['v-warn', '✕', u('vWarn'), u('vWarnSub')] }[rep.verdict] || ['v-notice', '!', u('vNotice'), ''];
    var c = counts(rep), t = rep.target;
    var when = new Date(rep.checked_at).toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });
    var h = '<div class="sc-card sc-sum"><div>' +
      '<span class="sc-verdict ' + v[0] + '"><span class="ico" aria-hidden="true">' + v[1] + '</span>' + esc(v[2]) + '</span>' +
      '<h2>' + esc(t.unicode || t.host).replace(/\./g, '.<wbr>') + '</h2>' + (t.title ? '<p class="sc-ptitle">' + quote(esc(t.title), lang) + '</p>' : '<p class="sc-ptitle"></p>') +
      '<p class="sc-ptitle">' + esc(v[3]) + '</p>' +
      '<ul class="sc-meta"><li>' + esc(u('final')) + ': <code>' + esc(t.final) + '</code></li><li>' + esc(u('status')) + ': <b>' + esc(t.status) + '</b></li>' +
      (t.hops && t.hops.length ? '<li>' + esc(u('redirects')) + ': <b>' + t.hops.length + '</b></li>' : '') +
      '<li>' + esc(u('when')) + ': <b>' + esc(when) + '</b>' + (rep.cached ? ' · ' + esc(u('cached')) : '') + '</li><li>' + esc(u('took')) + ': <b>' + (rep.took_ms / 1000).toFixed(1) + ' s</b></li></ul>' +
      '<div class="sc-counts">' + (c.fail ? '<span class="sc-count c-fail">' + esc(u('nFail')(c.fail)) + '</span>' : '') + (c.warn ? '<span class="sc-count c-warn">' + esc(u('nWarn')(c.warn)) + '</span>' : '') +
      '<span class="sc-count c-pass">' + esc(u('nPass')(c.pass)) + '</span><span class="sc-count c-info">' + esc(u('nInfo')(c.info)) + '</span></div>' +
      '<div class="sc-actions"><button type="button" class="sc-btn sc-btn-ghost" id="scCopy">' + esc(u('copy')) + '</button><button type="button" class="sc-btn sc-btn-ghost" id="scJson">' + esc(u('json')) + '</button><button type="button" class="sc-btn sc-btn-ghost" id="scNew">' + esc(u('again')) + '</button></div>' +
      '</div><div class="sc-grade-box"><div class="sc-grade" role="img" aria-label="' + esc(u('grade') + ' ' + rep.grade + ', ' + rep.score + '/100') + '"><div class="sc-grade-in"><span class="sc-grade-l">' + esc(rep.grade) + '</span><span class="sc-grade-s">' + esc(u('score')(rep.score)) + '</span></div></div><div class="sc-grade-cap">' + esc(u('grade')) + '</div></div></div>';
    h += '<div class="sc-cats">';
    rep.categories.forEach(function (cat) {
      if (!cat.items.length) return;
      var items = cat.items.slice().sort(function (a, b) { return ORDER[a.status] - ORDER[b.status]; });
      h += '<section class="sc-card sc-cat" aria-label="' + esc(u('cats')[cat.id]) + '"><div class="sc-cat-h"><span class="sc-cat-ico" aria-hidden="true">' + CAT_ICO[cat.id] + '</span><h3>' + esc(u('cats')[cat.id]) + '</h3><span class="sc-cat-dots" aria-hidden="true">' +
        items.map(function (i) { return '<i class="st-' + i.status + '"></i>'; }).join('') + '</span></div><ul class="sc-items">';
      items.forEach(function (it) {
        var x = itemText(it);
        h += '<li class="sc-item"><span class="sc-st st-' + it.status + '" title="' + esc(u('st')[it.status]) + '" aria-label="' + esc(u('st')[it.status]) + '">' + ST_ICO[it.status] + '</span><div><p class="sc-it-t">' + esc(x.t) + '</p><p class="sc-it-d">' + x.d + '</p>' +
          (x.w || x.f ? '<details class="sc-it-x"><summary>' + esc(x.w ? u('why') : u('fix')) + '</summary>' + (x.w ? '<p>' + esc(x.w) + '</p>' : '') + (x.f ? '<p><b>' + esc(u('fix')) + ':</b> ' + esc(x.f) + '</p>' : '') + '</details>' : '') + '</div></li>';
      });
      h += '</ul></section>';
    });
    h += '</div><p class="sc-note">' + esc(u('gradeNote')) + ' ' + esc(u('perfNote')) + '</p>';
    var box = $('scResult'); box.innerHTML = h; box.classList.remove('hidden');
    // inline style attributes are blocked by our CSP (style-src 'self'), so set the CSS variable from JS
    var g = box.querySelector('.sc-grade'); if (g) g.style.setProperty('--p', String(Number(rep.score) || 0));
    $('scCopy').onclick = function () { copyReport(rep, this); };
    $('scJson').onclick = function () { var b = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' }); var a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = 'kallubi-site-check-' + rep.target.host + '.json'; document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500); };
    $('scNew').onclick = function () { last = null; box.classList.add('hidden'); $('scUrl').value = ''; $('scUrl').focus(); window.scrollTo({ top: 0, behavior: 'smooth' }); };
  }
  // inert parsing: a DOMParser document never runs scripts or loads images (a detached <div> would)
  function plain(html) { try { return new DOMParser().parseFromString('<body>' + html, 'text/html').body.textContent || ''; } catch (e) { return ''; } }
  function copyReport(rep, btn) {
    var lines = ['Kallubi Site Check – ' + (rep.target.unicode || rep.target.host), rep.target.final, ({ none: u('vNone'), notice: u('vNotice'), warn: u('vWarn') })[rep.verdict] + ' · ' + u('grade') + ' ' + rep.grade + ' (' + rep.score + '/100)', new Date(rep.checked_at).toISOString(), ''];
    rep.categories.forEach(function (cat) { if (!cat.items.length) return; lines.push('## ' + u('cats')[cat.id]); cat.items.forEach(function (it) { var x = itemText(it); lines.push('[' + u('st')[it.status] + '] ' + x.t + ': ' + plain(x.d)); }); lines.push(''); });
    lines.push(u('disc'));
    var txt = lines.join('\n');
    var ok = function () { var o = btn.textContent; btn.textContent = u('copied'); setTimeout(function () { btn.textContent = o; }, 1600); };
    if (navigator.clipboard) navigator.clipboard.writeText(txt).then(ok, function () {}); 
  }

  /* ---------------- init ---------------- */
  var q = new URLSearchParams(location.search);
  var stored = null; try { stored = localStorage.getItem('kallubi-lang'); } catch (e) {}
  var initial = q.get('lang') || stored || ((navigator.language || '').toLowerCase().indexOf('de') === 0 ? 'de' : 'en');
  document.querySelectorAll('.sc-lang-btn').forEach(function (b) { b.addEventListener('click', function () { setLang(b.getAttribute('data-lang'), true); }); });
  $('scForm').addEventListener('submit', function (e) { e.preventDefault(); run($('scUrl').value); });
  document.querySelectorAll('[data-ex]').forEach(function (b) { b.addEventListener('click', function () { $('scUrl').value = b.getAttribute('data-ex'); run(b.getAttribute('data-ex')); }); });
  if (q.get('url')) $('scUrl').value = q.get('url').slice(0, 300);
  setLang(initial, false);
  fetch('/api/status').then(function (r) { return r.json(); }).then(function (j) {
    if (!j || !j.ok) return;
    document.querySelectorAll('.sc-gsb-only').forEach(function (el) { el.hidden = j.safe_browsing !== true; });
    if (j.safe_browsing === true) document.querySelectorAll('[data-i="f1p"]').forEach(function (el) { el.setAttribute('data-i', 'f1pG'); el.textContent = u('f1pG'); });
    cfg.ts = j.turnstile_sitekey || null; cfg.limit = j.limit; cfg.remaining = j.remaining; cfg.enabled = j.enabled; paintQuota();
    if (!j.enabled) { showErr('disabled'); $('scGo').disabled = true; }
  }).catch(function () {});
})();
