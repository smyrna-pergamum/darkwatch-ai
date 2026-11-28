/* DarkWatch AI website - texts. English lives in index.html; Turkish strings
   replace [data-i18n] elements. Dynamic content (screens, capabilities, demo
   lines) is kept here per language. Every fact comes from the project README. */
(function () {
  'use strict';

  const tr = {
    'skip': 'İçeriğe geç',
    'nav.how': 'Nasıl çalışır', 'nav.console': 'Panel', 'nav.risk': 'Risk puanı', 'nav.evidence': 'Delil', 'nav.start': 'Hızlı başlangıç',
    'hero.kicker': 'DarkWatch AI · v0.4.0 · Geliştirici önizlemesi',
    'hero.title': 'Verileriniz karanlıkta <span>göründüğü an haberiniz olsun.</span>',
    'hero.lead': 'Açık kaynaklı, kendi sunucunuzda çalışan darknet izleme ve tehdit istihbaratı. DarkWatch AI; Tor gizli servislerini, sızıntı veritabanlarını, leak ve paste koleksiyonlarını ve fidye yazılımı sızıntı sitelerini izler, <b>sizin</b> alan adlarınız, markalarınız, e-posta adresleriniz ya da diğer varlıklarınız ortaya çıktığında size haber verir.',
    's1.t': 'Topla', 's1.d': 'Doğrulanmış bir Tor bağlantısı üzerinden pasif olarak; ayrıca sızıntı ve istihbarat API’leriyle.',
    's2.t': 'Anla', 's2.d': 'Yerel bir yapay zekâ modeli sayfaları özetler, önem derecesi verir ve doğrulanmış göstergeleri çıkarır.',
    's3.t': 'Araştır', 's3.d': 'Yapay zekâ analist ajanı araç kullanır, kanıt gösterir ve harekete geçmeden önce onay ister.',
    'cta.download': 'v0.4.0’ı indir', 'cta.source': 'GitHub’da kaynak kod',
    'feed.title': 'Temas akışı', 'feed.note': 'Demo verisi · kurgusal kuruluş "ACME Corp"',
    'pipe.title': 'Bir forumdaki fısıltıdan <em>delilli bir vakaya.</em>',
    'pipe.lead': 'Beş aşama, hepsi kendi makinenizde. Açılış bağımlılık sırasıyla yürür: veritabanı, Tor, yapay zekâ, zamanlayıcı.',
    'p1.t': 'Topla', 'p1.d': 'Her çalıştırmadan önce çıkış düğümünü doğrulayan, yalnızca GET yapan Tor tarayıcısı; ayrıca HIBP, Intelligence X, ransomware.live, Ahmia ve daha fazlası olmak üzere 14 istihbarat kaynağı.',
    'p2.t': 'Anla', 'p2.d': 'Yerel model özet ve önem derecesi yazar; göstergeler doğrulanır (onion v3 sağlama toplamı, Base58Check, Bech32) ve uydurmaya karşı denetlenir.',
    'p3.t': 'Araştır', 'p3.d': 'Yapay zekâ analist ajanı araç çağırır, kanıt gösterir ve her durum değişikliğinden önce insan onayı ister.',
    'p4.t': 'Öğren', 'p4.d': 'Düzeltmeleriniz derslere, gürültü kurallarına ve regresyon testlerine dönüşür; model yeniden eğitilmez, sayfa içeriğine güvenilmez.',
    'p5.t': 'Profille ve devret', 'p5.d': 'Tehdit aktörleri, kuruluş başına risk puanı ve doğrulanabilir delil zinciri; müdahale için IncidentForge’a aktarılır.',
    'demo.title': 'Bir taramayı <em>satır satır izleyin.</em>',
    'demo.lead': 'Bir izleme terimi yazın ve DarkWatch AI’ın bir bulguyla ne yaptığını görmek için benzetimli bir tarama çalıştırın.',
    'demo.term': 'İzleme terimi', 'demo.mode': 'Tarama kipi', 'demo.run': 'Demo taramayı başlat',
    'demo.note': 'Tarayıcınızda çalışan bir benzetim; hiçbir yere veri gönderilmez. Gerçek tarayıcı yalnızca sizin makinenizde çalışır; asla oturum açmaz, kayıt olmaz, gönderi yazmaz, satın almaz, dosya indirmez.',
    'con.title': 'Tüm tablo için <em>tek bir panel.</em>',
    'con.lead': '127.0.0.1:8000 adresinde çalışır. Genel Bakış sayfasındaki kurulum listesi sizi sırasıyla Tor, yapay zekâ, kuruluşunuz, hedefler ve ilk tarama adımlarından geçirir.',
    'con.demo': 'Demo verisiyle',
    'risk.title': 'Hesabını <em>gösteren bir risk puanı.</em>',
    'risk.lead': 'Her uyarı 0–100 arası bir puan ve onu oluşturan etkenleri alır. Girdileri değiştirin, platformun kullandığı formülün aynısını izleyin.',
    'risk.sev': 'Önem derecesi', 'risk.class': 'Tehdit sınıfı', 'risk.asset': 'Eşleşen varlık',
    'risk.triage': 'Yapay zekâ ön değerlendirmesi (güven ≥ 0,7)', 'risk.tri0': 'yok', 'risk.tri1': 'gerçek pozitif', 'risk.tri2': 'yanlış pozitif',
    'risk.seen': 'Görülme sayısı', 'risk.actor': 'Bilinen bir tehdit aktörüne bağlı',
    'ev.title': 'Kurcalandığını <em>fark eden delil.</em>',
    'ev.lead': 'Anlık görüntüler SHA-256 özetleriyle adreslenir ve her gözetim kaydı bir öncekinin özetini içerir. Bir kaydı değiştirin; doğrulama o noktadan itibaren bozulur. Deneyin.',
    'ev.tamper': '02. kaydı kurcala', 'ev.verify': 'Zinciri doğrula',
    'cap.title': 'Dışarıdan içeriye tehdit görünümü için <em>gereken her şey.</em>',
    'mod.title': 'Küçük yerel modeller. <em>Veri dışarı çıkmaz.</em>',
    'mod.lead': 'Her girdi modelin bağlam penceresine sığacak şekilde parçalara bölünür; böylece küçük GGUF modelleri de çalışır. Yapay zekâ olmadan her şey kurallarla çalışmaya devam eder.',
    'mod.order': 'açılış sırası', 'mod.defer': 'Tor kapalıyken vadesi gelen taramalar başarısız olmaz, ertelenir',
    'qs.title': '<em>Üç dakikada</em> çalışır durumda.',
    'qs.t1': 'Sürüm paketi', 'qs.t2': 'Kaynaktan',
    'qs.b1': 'Releases sayfasından <code>darkweb-monitor-0.4.0-&lt;windows|linux|macos&gt;-&lt;arch&gt;.zip</code> dosyasını indirip açın.',
    'qs.b2': '<code>DarkWebMonitor.exe</code> dosyasına çift tıklayın (ya da <code>./DarkWebMonitor</code> çalıştırın). Panel http://127.0.0.1:8000 adresinde açılır.',
    'qs.b3': '<b>Kurulum — bu sırayla</b> kartını izleyin: Tor, yerleşik yapay zekâ, kuruluş, hedefler, ilk tarama.',
    'ru.title': 'Yalnızca kendi kuruluşunuzun yetkili ve savunma amaçlı izlenmesi için.',
    'ru.1': 'Yalıtılmış bir ortamda ve yazılı onayla çalıştırın. <code>TOR_REQUIRED=true</code> ve varsayılan <code>same_site</code> kapsamını koruyun.',
    'ru.2': 'Saklama süresini veri koruma yükümlülüklerinize (KVKK / GDPR) göre ayarlayın.',
    'ru.3': 'Bazı dark web içeriklerine erişmek veya bunları saklamak yasa dışı olabilir. Yargı bölgeniz için hukuki görüş alın.',
    'ru.4': 'Geliştirici önizlemesi yazılımıdır; güvenlik denetiminden geçmemiştir.',
    'foot.p': 'Açık kaynaklı, yapay zekâ destekli darknet izleme ve tehdit istihbaratı. Kendi sunucunuzda, savunma amaçlı, yerel öncelikli. MIT lisanslı.',
    'foot.sig': 'yalnızca pasif, yetkili ve savunma amaçlı kullanım'
  };

  const shots = {
    en: [
      ['overview', 'Overview', 'open alerts, activity, organisation risk, threat classes and actors'],
      ['orgs', 'Organizations', 'tenants with their risk score, assets and open alerts'],
      ['actors', 'Threat actors', 'forum authors and ransomware groups, linked by shared contacts'],
      ['graph', 'Entity graph', 'organisations, assets, alerts, sites, indicators and actors'],
      ['evidence', 'Evidence', 'SHA-256 snapshots with a verifiable chain of custody'],
      ['analyst', 'AI Analyst', 'live transcript, tool calls, approvals and the final report'],
      ['learning', 'Learning', 'AI agreement, lessons, noise rules and regression tests'],
      ['ai-models', 'AI & Models', 'providers, privacy routing and local GGUF models']
    ],
    tr: [
      ['overview', 'Genel Bakış', 'açık uyarılar, etkinlik, kuruluş riski, tehdit sınıfları ve aktörler'],
      ['orgs', 'Kuruluşlar', 'risk puanı, varlıkları ve açık uyarılarıyla kiracılar'],
      ['actors', 'Tehdit aktörleri', 'ortak iletişim bilgileriyle bağlanan forum yazarları ve fidye grupları'],
      ['graph', 'Varlık grafiği', 'kuruluşlar, varlıklar, uyarılar, siteler, göstergeler ve aktörler'],
      ['evidence', 'Delil', 'doğrulanabilir gözetim zinciriyle SHA-256 anlık görüntüler'],
      ['analyst', 'YZ Analist', 'canlı döküm, araç çağrıları, onaylar ve son rapor'],
      ['learning', 'Öğrenme', 'YZ uyumu, dersler, gürültü kuralları ve regresyon testleri'],
      ['ai-models', 'YZ ve Modeller', 'sağlayıcılar, gizlilik yönlendirmesi ve yerel GGUF modelleri']
    ]
  };

  const caps = {
    en: [
      ['Collection', 'Tor SOCKS5h crawler, GET-only, exit verified before every run, byte cap, content-type allow-list and a safety filter that discards abuse content unread.'],
      ['Crawl modes', 'standard (breadth-first), smart (links ranked by relevance to your watchlist) and agent (an LLM chooses the next in-scope link; every decision is logged).'],
      ['14 intel sources', 'Have I Been Pwned, Intelligence X, LeakCheck, DeHashed, Hudson Rock, ransomware.live, Ahmia and onion search engines, crt.sh, urlscan.io, Shodan, GitHub and custom JSON APIs.'],
      ['Indicators', 'Validated IPv4, BTC, ETH, XMR, v3 onion, hashes, CVE, Telegram, Jabber and credentials with the password masked; CISA KEV and Feodo correlation.'],
      ['Alerts', 'Deduplicated across runs and sources, AI triage, defanged URLs; Discord, Slack, Teams, Telegram, e-mail and webhooks.'],
      ['Natural-language tasks', 'Tell DarkWatch AI what to do in Turkish or English, once or as a scheduled mission.'],
      ['Organisations', 'Multi-tenant assets (domain, brand, employee e-mail, executive, IP, wallet), tenant-scoped API keys and an exposure view.'],
      ['Threat intelligence', '12 threat classes with MITRE ATT&CK hints, actor profiling, entity graph and onion page change diffs.'],
      ['Sharing', 'Export CSV, JSON, STIX 2.1 and MISP; push alerts to MISP; escalate to IncidentForge.'],
      ['Governance', 'Audit log, retention policy, API-key auth, no wildcard CORS, CSP and security headers, non-destructive schema upgrades.']
    ],
    tr: [
      ['Toplama', 'Tor SOCKS5h tarayıcı, yalnızca GET, her çalıştırmadan önce çıkış doğrulaması, bayt sınırı, içerik türü izin listesi ve istismar içeriğini okumadan atan güvenlik filtresi.'],
      ['Tarama kipleri', 'standart (önce genişlik), akıllı (bağlantılar izleme listenize göre sıralanır) ve ajan (bir LLM kapsam içindeki sonraki bağlantıyı seçer; her karar kaydedilir).'],
      ['14 istihbarat kaynağı', 'Have I Been Pwned, Intelligence X, LeakCheck, DeHashed, Hudson Rock, ransomware.live, Ahmia ve onion arama motorları, crt.sh, urlscan.io, Shodan, GitHub ve özel JSON API’ler.'],
      ['Göstergeler', 'Doğrulanmış IPv4, BTC, ETH, XMR, v3 onion, özetler, CVE, Telegram, Jabber ve parolası maskelenmiş kimlik bilgileri; CISA KEV ve Feodo eşleştirmesi.'],
      ['Uyarılar', 'Çalıştırmalar ve kaynaklar arasında tekilleştirme, YZ ön değerlendirmesi, etkisizleştirilmiş URL’ler; Discord, Slack, Teams, Telegram, e-posta ve webhook.'],
      ['Doğal dilde görevler', 'DarkWatch AI’a ne yapacağını Türkçe veya İngilizce söyleyin; bir kez ya da zamanlanmış görev olarak.'],
      ['Kuruluşlar', 'Çok kiracılı varlıklar (alan adı, marka, çalışan e-postası, yönetici, IP, cüzdan), kiracıya özel API anahtarları ve maruziyet görünümü.'],
      ['Tehdit istihbaratı', 'MITRE ATT&CK ipuçlarıyla 12 tehdit sınıfı, aktör profilleme, varlık grafiği ve onion sayfa değişiklik farkları.'],
      ['Paylaşım', 'CSV, JSON, STIX 2.1 ve MISP dışa aktarımı; uyarıları MISP’e gönderme; IncidentForge’a aktarma.'],
      ['Yönetişim', 'Denetim kaydı, saklama politikası, API anahtarıyla kimlik doğrulama, joker CORS yok, CSP ve güvenlik başlıkları, veri kaybettirmeyen şema yükseltmeleri.']
    ]
  };

  // Demo contacts for the radar (fictional organisation, like the README screenshots).
  const contacts = [
    { a: 38, r: .62, sev: 'crit', en: "ransomware.live · 'ACME Corp' listed", tr: "ransomware.live · 'ACME Corp' listelendi" },
    { a: 112, r: .78, sev: 'high', en: 'onion forum · [SALE] acme-corp.com VPN access', tr: 'onion forum · [SATIŞ] acme-corp.com VPN erişimi' },
    { a: 196, r: .48, sev: 'high', en: 'stealer logs shop · globex.com', tr: 'stealer log dükkânı · globex.com' },
    { a: 262, r: .7, sev: 'med', en: 'crt.sh · acme-c0rp.com look-alike', tr: 'crt.sh · acme-c0rp.com benzeri alan adı' },
    { a: 318, r: .4, sev: 'low', en: "psbdmp · paste mentions 'Example'", tr: "psbdmp · paste içinde 'Example' geçiyor" }
  ];

  window.DW = { tr, shots, caps, contacts };
})();
