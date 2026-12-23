// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { FindingTexts } from "./findings.en";

/** Turkish texts of the findings in lib/findings.ts. See tr.ts for conventions. */
export const findingsTr: FindingTexts = {
  userOn: (user, computer) => `${user} → ${computer}`,

  vuln: {
    upgrade: (pkg, version, fix) => `Yükseltin: ${pkg} ${version} → ${fix}`,
    noFix: (pkg, version) => `Henüz düzeltmesi yok: ${pkg} ${version}`,
    summary: (n, ids) => `${n} bilinen zafiyet (${ids}). `,
    kev: " CISA KEV listesinde: gerçek saldırılarda kullanılıyor.",
    fixSteps: (pkg, fixes) => [
      `${pkg} paketini şu sürüme (veya daha yenisine) yükseltin: ${fixes.join(" veya ")}. Ardından etkilenen uygulamayı yeniden derleyip dağıtın.`,
      "Bulgunun kapandığını doğrulamak için ajanı (syft + grype) yeniden çalıştırın.",
    ],
    noFixSteps: [
      "Üreticinin henüz bir düzeltmesi yok: etkilenen servisin erişilebilirliğini sınırlayın (ağ politikası, WAF, özellik bayrakları).",
      "Güvenlik duyurusunu takip edin; bağımlılığın bakımı yapılmıyorsa değiştirin.",
    ],
  },
  smbSigning: {
    title: "SMB imzalama zorunlu değil",
    summary: (hosts) =>
      `${hosts} host imzasız SMB oturumlarını kabul ediyor; yakalanan NTLM kimlik doğrulamaları bunlara aktarılabilir (NTLM relay).`,
    onPath: " Bu makinelerin bazılarında Domain Admin oturumları var: bir yöneticinin kimlik doğrulamasını oraya aktarmak bu kimlik bilgilerini açığa çıkarır.",
    remediation: [
      "Sunucu ve istemcilerde SMB imzalamayı zorunlu kılın (Grup İlkesi: \"Microsoft ağ sunucusu: İletişimleri dijital olarak imzala (her zaman)\").",
      "Mümkün olan yerlerde NTLM'yi kapatın; hâlâ kullanan servislerde Extended Protection for Authentication'ı etkinleştirin.",
    ],
  },
  controls: {
    evidence: (computer, laps, signing) =>
      `${computer}: LAPS ${laps ? "var" : "yok"}, SMB imzalama ${signing || "bilinmiyor"}`,
    weak: " Bu bilgisayarların bazılarında ne LAPS ne de zorunlu SMB imzalama var; bu, onları ve bellekteki kimlik bilgilerini ele geçirmeyi kolaylaştırır.",
    lapsOnPath: " Domain Admin'ler bu bilgisayarların bazılarında oturum açıyor.",
  },
  ai: {
    services: {
      ray: {
        title: "Ray panosu veya iş API'si erişilebilir",
        why: "Ray'in iş API'si tasarımı gereği rastgele kod çalıştırır ve kimlik doğrulaması yoktur; açık kümeler toplu olarak istismar edilmiştir (ShadowRay).",
        fix: [
          "Ray panosunu (8265) localhost'a bağlayın veya kimlik doğrulayan bir proxy arkasına alın.",
          "Erişimi yalnızca iş gönderen hostlara açın ve kümede bilinmeyen işleri kontrol edin.",
        ],
      },
      ollama: {
        title: "Ollama API'si kimlik doğrulamasız erişilebilir",
        why: "Ulaşabilen herkes model çalıştırabilir, indirebilir, kopyalayabilir veya silebilir ve GPU'yu kullanabilir.",
        fix: [
          "Ollama'yı localhost'a bağlayın (OLLAMA_HOST=127.0.0.1) veya kimlik doğrulama isteyen bir proxy arkasına alın.",
          "11434 portunu yalnızca ihtiyaç duyan uygulamalara açın.",
        ],
      },
      jupyter: {
        title: "Jupyter notebook sunucusu erişilebilir",
        why: "Notebook sunucusu uzak bir kabuktur: eksik veya zayıf bir token, notebook kullanıcısı olarak kod çalıştırma imkânı verir.",
        fix: [
          "Token veya parola zorunlu kılın ve bir proxy arkasında TLS ile sunun.",
          "Erişimi ihtiyacı olan kullanıcılarla sınırlayın; tek oturum açmalı JupyterHub tercih edin.",
        ],
      },
      llmApi: {
        title: "Ağda LLM çıkarım API'leri",
        why: "Çıkarım sunucuları (vLLM, TGI, llama.cpp, LiteLLM…) çoğu zaman kimlik doğrulamasız çalışır: herkes modelleri kullanabilir, günlüklerdeki istemleri okuyabilir veya GPU'yu tüketebilir.",
        fix: [
          "API anahtarı zorunlu kılın veya sunucuyu kimlik doğrulayan bir ağ geçidinin arkasına alın.",
          "Erişimi yalnızca onu çağıran uygulamalara açın.",
        ],
      },
      mlflow: {
        title: "MLflow izleme sunucusu erişilebilir",
        why: "MLflow varsayılan olarak kimlik doğrulamasızdır ve dizin geçişi ile uzaktan kod çalıştırma açıkları olmuştur; modelleri ve deney verilerini tutar.",
        fix: [
          "MLflow kimlik doğrulamasını etkinleştirin veya kimlik doğrulayan bir proxy arkasına alın.",
          "MLflow'u güncel tutun ve erişimi ML ekibiyle sınırlayın.",
        ],
      },
      mlUi: {
        title: "ML demo arayüzleri erişilebilir (Gradio / ComfyUI / Streamlit)",
        why: "Demo arayüzleri nadiren sıkılaştırılır: modelleri, yüklenen dosyaları ve bazen dosya sistemini açığa çıkarır.",
        fix: [
          "Kimlik doğrulama ekleyin veya localhost'a bağlayıp VPN ya da proxy üzerinden erişin.",
          "Artık kullanılmayan demo uygulamalarını kaldırın.",
        ],
      },
      vectorDb: {
        title: "Vektör veritabanları erişilebilir",
        why: "Vektör depoları (Qdrant, Milvus, Chroma, Weaviate) çoğu zaman kimlik doğrulamasız çalışır ve iç belgelerin gömülü kopyalarını tutar.",
        fix: [
          "API anahtarlarını veya kimlik doğrulamayı ve TLS'yi etkinleştirin.",
          "Erişimi yalnızca onları kullanan uygulamalara açın.",
        ],
      },
    },
    vulnerable: {
      title: (n) => `${n} yapay zeka/ML paketinde ciddi zafiyet var`,
      summary:
        "Yapay zeka çatıları ve SDK'ları model yükler, araç çalıştırır ve güvenilmeyen istemleri işler: zafiyetleri çoğu zaman kod çalıştırmaya yol açar. Bu paketler Zafiyet altında da listelenir.",
      remediation: [
        "Aşağıdaki paketleri, CISA KEV'dekilerden başlayarak güncelleyin.",
        "Modelleri yalnızca güvenilir kaynaklardan yükleyin; pickle tabanlı biçimler yerine safetensors tercih edin.",
      ],
    },
    inventory: {
      title: (pkgs, devices) => `${devices} cihazda yapay zeka yazılımı (${pkgs} paket)`,
      summary:
        "SBOM'larda bulunan yapay zeka/ML çatıları, LLM SDK'ları, MCP kütüphaneleri ve vektör deposu istemcilerinin envanteri. Her kullanımın bilinen ve onaylı olduğunu kontrol edin.",
      remediation: [
        "Bu uygulamaların onaylı olduğunu ve veri akışlarının (istemler, belgeler, API anahtarları) bilindiğini doğrulayın.",
        "Yapay zeka SDK'larını düzenli bağımlılık güncelleme sürecine dahil edin.",
      ],
    },
  },
  vex: {
    title: (n) => `VEX ile bastırılan ${n} zafiyet eşleşmesi`,
    summary:
      "VEX beyanları bu eşleşmeleri etkilenmiyor veya düzeltildi olarak işaretler; bu yüzden diğer bulgulara dahil edilmezler. Yazılım veya beyanlar değiştiğinde gözden geçirin.",
    remediation: [
      "Her beyanın çalıştırdığınız sürüm için hâlâ geçerli olduğunu doğrulayın.",
      "Bir eşleşmeyi geri getirmek için durumu affected veya under_investigation olan daha yeni bir VEX beyanı içe aktarın.",
    ],
    status: {
      not_affected: "etkilenmiyor",
      fixed: "düzeltildi",
      affected: "etkileniyor",
      under_investigation: "inceleniyor",
    },
    underInvestigation: " · VEX: inceleniyor",
  },
  lowVulns: {
    title: (n) => `Düşük önem dereceli zafiyet içeren ${n} paketi yamalayın`,
    summary:
      "Tek başlarına riskleri düşük veya önemsizdir, ancak düzenli bağımlılık güncellemelerine dahil edilmelidir.",
    remediation: [
      "Bu paketler için düzenli bağımlılık güncellemeleri planlayın (Renovate / Dependabot).",
    ],
  },

  services: {
    shell: {
      title: "Erişime açık, şifresiz uzak kabuklar (Telnet / r-servisleri)",
      why: "Kimlik bilgileri ve oturumlar şifrelenmeden iletilir; dinlenebilir veya ele geçirilebilir.",
      fix: [
        "Telnet / r-servislerini kapatın ve anahtarla kimlik doğrulamalı SSH kullanın.",
        "TCP 23 ve 512-514 portlarını ağ sınırında engelleyin.",
      ],
    },
    ftp: {
      title: "Şifresiz dosya aktarımı (FTP / TFTP)",
      why: "FTP kimlik bilgilerini düz metin olarak gönderir; TFTP'de ise hiç kimlik doğrulama yoktur.",
      fix: [
        "Yerine SFTP / FTPS veya HTTPS ile yükleme kullanın.",
        "FTP kalmak zorundaysa anonim oturumu kapatın ve kaynak ağları sınırlandırın.",
      ],
    },
    datastore: {
      title: "Ağ geçidi olmadan erişilebilen veri depoları / daemon'lar",
      why: "Redis, Elasticsearch, MongoDB, Memcached ve Docker API sıklıkla kimlik doğrulama olmadan kurulur.",
      fix: [
        "Bu servisleri yalnızca localhost'a veya özel bir ağ segmentine bağlayın.",
        "Kimlik doğrulamayı ve TLS'i etkinleştirin, portları güvenlik duvarıyla koruyun.",
      ],
    },
    database: {
      title: "Ağdan doğrudan erişilebilen veritabanları",
      why: "Veritabanlarının doğrudan erişime açık olması, kimlik bilgisi doldurma (credential stuffing) ve istismar saldırıları için saldırı yüzeyini genişletir.",
      fix: [
        "Veritabanı portlarına yalnızca uygulama sunucularından izin verin.",
        "TLS'i ve düzenli değiştirilen güçlü kimlik bilgilerini zorunlu kılın.",
      ],
    },
    remote: {
      title: "Erişime açık uzak masaüstü / uzaktan yönetim",
      why: "RDP, VNC ve WinRM, kaba kuvvet saldırılarının ve yanal hareketin başlıca hedefleridir.",
      fix: [
        "Uzaktan yönetime yalnızca VPN veya bastion host üzerinden izin verin.",
        "NLA / MFA zorunlu kılın ve art arda başarısız denemelerde hesabı kilitleyin.",
      ],
    },
    smb: {
      title: "Erişime açık SMB dosya paylaşımı",
      why: "SMB, yanal hareket ve relay saldırılarında kullanılır (geçmişte solucan gibi yayılan istismarlarda da kullanılmıştır).",
      fix: [
        "SMBv1'i kapatın, SMB imzalamayı zorunlu kılın.",
        "TCP 139/445 erişimini yalnızca ihtiyaç duyan hostlarla sınırlandırın.",
      ],
    },
    snmp: {
      title: "Erişime açık SNMP",
      why: "SNMP v1/v2c, çoğu zaman varsayılan değerde (public / private) bırakılan düz metin topluluk dizeleri kullanır.",
      fix: [
        "authPriv ile SNMPv3'e geçin.",
        "Varsayılan topluluk dizelerini değiştirin ve kaynakları sınırlandırın.",
      ],
    },
  },
  serviceSummary: (services, hosts, why) =>
    `${hosts} hostta ${services} servis. ${why}`,
  unidentified: {
    title: "Sürümü belirlenemeyen servisler",
    summary: (n) =>
      `${n} açık portun sürüm bilgisi belirlenemedi; bu nedenle zafiyet verileriyle eşleştirilemiyor.`,
    remediation: [
      "Ajanı, bu portlara erişebilen bir hosttan nmap servis tespiti (-sV) ile çalıştırın.",
      "Gerekmeyen portları kapatın.",
    ],
  },

  dcsync: {
    title: "Etki alanında DCSync yapabilen güvenlik sorumluları",
    summary: (n) =>
      `${n} güvenlik sorumlusu dizin sırlarını (krbtgt dahil tüm parola özetlerini) çoğaltabiliyor.`,
    remediation: [
      "Etki alanı denetleyicisi veya onaylı eşitleme hesabı olmayan her sorumludan 'Replicating Directory Changes (All)' haklarını kaldırın.",
      "Beklenmeyen çoğaltmalar için 4662 olayını DS-Replication GUID'leriyle izleyin.",
    ],
  },
  kerberoast: {
    title: "Kerberoasting'e açık hesaplar",
    summary: (n) =>
      `SPN tanımlı ${n} etkin kullanıcı: etki alanındaki herkes bilet isteyip parolayı çevrimdışı kırabilir.`,
    withPath: (withPath, total) =>
      withPath === total
        ? ` ${total > 1 ? "Hepsinin" : "Bu hesabın"} Domain Admins grubuna giden bir yolu var.`
        : ` Domain Admins grubuna giden yolu olan hesap sayısı: ${withPath}.`,
    remediation: [
      "Servisleri, 120 karakterlik otomatik parolalı grup Yönetilen Hizmet Hesaplarına (gMSA) taşıyın.",
      "Bu mümkün değilse en az 25 karakterlik rastgele parolalar belirleyin ve yalnızca AES Kerberos şifrelemesini zorunlu kılın.",
      "Servis hesaplarındaki gereksiz SPN'leri ve ayrıcalıkları kaldırın.",
    ],
  },
  asrep: {
    title: "AS-REP roasting'e açık hesaplar (ön kimlik doğrulaması kapalı)",
    summary: (n) =>
      `${n} hesap Kerberos ön kimlik doğrulaması gerektirmiyor; parola özetleri kimlik bilgisi olmadan istenebilir.`,
    remediation: [
      "Bu hesaplarda 'Do not require Kerberos preauthentication' seçeneğini kapatın.",
      "Ardından parolalarını değiştirin.",
    ],
  },
  unconstrained: {
    title: "DC olmayan bilgisayarlarda kısıtlamasız delegasyon",
    summary: (n) =>
      `${n} bilgisayar, kendisinde kimlik doğrulayan her kullanıcının TGT'sini önbelleğe alıyor; ele geçirilirse bu kimlikler de ele geçer (printer bug / kimlik doğrulamaya zorlama).`,
    remediation: [
      "Kısıtlı veya kaynak tabanlı kısıtlı delegasyona geçin.",
      "Ayrıcalıklı hesapları 'Protected Users' grubuna ekleyin ve 'hassas, delege edilemez' olarak işaretleyin.",
    ],
  },
  daSessions: {
    title: "Üye bilgisayarlarda Domain Admin oturumları",
    summary: (computers) =>
      `Domain Admins üyelerinin ${computers} bilgisayarda açık oturumu var. Bu bilgisayarlarda yerel yönetici olan herkes kimlik bilgilerini çalabilir.`,
    remediation: [
      "Katmanlı yönetim modeline geçin: Domain Admins üyeleri yalnızca etki alanı denetleyicilerinde / PAW'larda oturum açsın.",
      "Günlük işler için ayrı, en az yetkili hesaplar kullanın.",
    ],
  },
  aws: {
    rootMfa: {
      title: "AWS kök kullanıcısında MFA yok",
      summary: (n) =>
        `${n} AWS hesabının kök kullanıcısında çok faktörlü kimlik doğrulama yok. Kök kullanıcı hesapta her şeyi yapabilir, hesabı kapatmak dahil, ve hiçbir politika onu kısıtlayamaz.`,
      remediation: [
        "Kök kullanıcıda MFA'yı etkinleştirin, tercihen bir donanım güvenlik anahtarıyla, ve anahtarı güvenli bir yerde saklayın.",
        "Kök kullanıcıyı günlük işler için kullanmayın; IAM Identity Center veya IAM rolleriyle oturum açın.",
      ],
    },
    rootKeys: {
      title: "AWS kök kullanıcısının erişim anahtarları var",
      summary: (n) => `${n} AWS hesabının kök kullanıcısının erişim anahtarı var. Sızan bir kök anahtarı, MFA olmadan hesabın tam ve sınırsız denetimini verir.`,
      remediation: ["Kök kullanıcının erişim anahtarlarını silin (IAM konsolu, kök kullanıcının güvenlik kimlik bilgileri).", "Otomasyon için kısa ömürlü kimlik bilgileri veren roller kullanın."],
    },
    consoleNoMfa: {
      title: "IAM kullanıcıları konsola MFA olmadan giriyor",
      summary: (n) => `${n} IAM kullanıcısının konsol parolası var ama MFA cihazı yok. Oltalamayla ele geçirilen ya da başka yerde kullanılan bir parola oturum açmaya yeter.`,
      remediation: [
        "Her konsol kullanıcısı için MFA zorunlu tutun ve aws:MultiFactorAuthPresent olmadan işlemleri reddeden bir politikayla uygulayın.",
        "Daha iyisi: kişileri IAM Identity Center'a (SSO) taşıyın ve IAM kullanıcı parolalarını kaldırın.",
      ],
    },
    oldKeys: {
      title: "90 günden eski erişim anahtarları",
      summary: (n) => `${n} etkin erişim anahtarı 90 günden eski. Uzun ömürlü anahtarlar betiklerde, CI kayıtlarında ve dizüstü bilgisayarlarda kalır.`,
      remediation: ["Anahtarları yenileyin ya da daha iyisi rollerle değiştirin (CI için OIDC, iş yükleri için instance veya task rolleri).", "Kimsenin kullanmadığı anahtarları silin."],
      entry: (user, days) => `${user}: anahtar ${days} günlük`,
    },
    unused: {
      title: "Kullanılmayan AWS kimlik bilgileri",
      summary: (n) => `${n} parola veya erişim anahtarı 90 gün ya da daha uzun süredir kullanılmıyor ama hâlâ geçerli.`,
      remediation: ["90 gündür kullanılmayan kimlik bilgilerini devre dışı bırakın veya silin.", "Ait oldukları IAM kullanıcılarını gözden geçirin; ayrılan kişilerin kullanıcılarını kaldırın."],
      entry: (user, what, days) => `${user}: ${what === "key" ? "erişim anahtarı" : "konsol parolası"} ${days} gündür kullanılmıyor`,
    },
    privilegedUsers: {
      title: "Yönetici erişimi olan IAM kullanıcıları",
      summary: (n) =>
        `${n} IAM kullanıcısının yönetici erişimi ya da yönetici olmaya götüren IAM hakları var. Bu haklara sahip uzun ömürlü kullanıcı kimlik bilgileri hesaptaki en değerli anahtarlardır.`,
      remediation: [
        "Yöneticilere IAM kullanıcılarında kalıcı haklar yerine (MFA ile) üstlendikleri roller verin.",
        "* üzerindeki iam:CreatePolicyVersion veya iam:Attach*Policy gibi IAM izinlerini dar izinlerle değiştirin.",
      ],
      entry: (user, admin, via) => `${user}: ${admin ? "yönetici" : "yöneticiliğe yükselebilir"}${via ? ` (${via})` : ""}`,
    },
    trustAnyone: {
      title: "Herkesin üstlenebildiği IAM rolleri",
      summary: (n) => `${n} IAM rolü her AWS sorumlusuna ("*") koşulsuz güveniyor: dünyadaki herhangi bir AWS hesabı bu rolleri üstlenebilir.`,
      remediation: ["Rolü üstlenebilecek hesapları veya sorumluları güven politikasında açıkça belirtin.", "Geniş olması gerekiyorsa aws:PrincipalOrgID gibi koşullar ekleyin."],
    },
    trustExternal: {
      title: "Başka AWS hesaplarının güvendiği IAM rolleri",
      summary: (n) => `${n} IAM rolü, Itopsy'nin görmediği AWS hesaplarından üstlenilebiliyor. O hesapları denetleyen, sizin hesabınızda işlem yapar.`,
      remediation: [
        "Güvenilen her hesabın bilinen (bir tedarikçi, sizin başka bir hesabınız) ve hâlâ gerekli olduğunu doğrulayın.",
        "Tedarikçi rolleri için sts:ExternalId zorunlu tutun (confused deputy koruması) ve izinlerini dar tutun.",
      ],
      entry: (role, accounts, admin, ext) => `${role} ← ${accounts}${admin ? ", yönetici" : ""}${ext ? "" : ", external id yok"}`,
    },
    openAdmin: {
      title: "Yönetim ve veritabanı portları internete açık",
      summary: (n) => `Genel adresi olan ${n} EC2 sunucusunun güvenlik grupları uzaktan yönetim veya veritabanı portlarını 0.0.0.0/0'a açıyor.`,
      remediation: [
        "0.0.0.0/0 kurallarını kaldırın; yalnızca bilinen adreslere izin verin ya da sunuculara Systems Manager Session Manager veya VPN ile erişin.",
        "Veritabanlarını genel adresi olmayan özel alt ağlarda tutun.",
      ],
      entry: (instance, ports) => `${instance}: ${ports}`,
    },
    imds: {
      title: "EC2 sunucuları IMDSv1'e izin veriyor",
      summary: (n) =>
        `${n} sunucu hâlâ IMDSv1 kabul ediyor. Sunucudaki herhangi bir uygulamadaki sunucu taraflı istek sahteciliği (SSRF) hatası, rolün kimlik bilgilerini açığa çıkarır.`,
      remediation: ["Her sunucuda ve başlatma şablonlarında IMDSv2'yi zorunlu tutun (HttpTokens=required).", "Hesap varsayılanını ec2:ModifyInstanceMetadataDefaults ile ayarlayın."],
    },
    publicBuckets: {
      title: "Herkese açık S3 kovaları",
      summary: (n) => `${n} S3 kovası, kova politikası veya ACL üzerinden herkese açık.`,
      remediation: [
        "Bir kova bilerek herkese açık değilse, hesap ve kovalar için S3 Block Public Access'i açın.",
        "Herkese açık içeriği, herkese açık bir kova yerine origin access control ile CloudFront üzerinden sunun.",
      ],
    },
    passwordPolicy: {
      title: "Zayıf veya eksik IAM parola politikası",
      summary: (n) => `Konsol kullanıcıları olan ${n} AWS hesabında parola politikası yok ya da 14 karakterden kısa parolalara izin veriyor.`,
      remediation: ["Hesap parola politikası belirleyin: en az 14 karakter ve yeniden kullanımı engelleme.", "Kimlik sağlayıcınızın politikasının geçerli olduğu IAM Identity Center'ı tercih edin."],
    },
    exposedVulnerable: {
      title: "İnternete açık EC2 sunucusu zafiyetli yazılım çalıştırıyor",
      summary: (n) =>
        `Genel adresi ve açık gelen kuralları olan ${n} sunucu, kritik, yüksek veya aktif olarak istismar edilen zafiyetleri olan yazılımlar çalıştırıyor (eşleştirmeyle bağlanan ajan SBOM'u).`,
      remediation: ["Önce bu sunuculardaki zafiyetli paketleri güncelleyin.", "O zamana kadar güvenlik gruplarını erişmesi gereken adreslerle sınırlayın."],
      entry: (instance, ids) => `${instance}: ${ids}`,
    },
  },
  azure: {
    vmIdentity: {
      title: "Yönetilen kimliği kaynakları denetleyen Azure VM'leri",
      summary: (n) =>
        `${n} sanal makinenin yönetilen kimliği Owner, Contributor veya User Access Administrator rolüne sahip. VM'de kod çalıştıran herkes meta veri uç noktasından bu kimliğin belirtecini alır ve rolün kapsadığı her şeyi denetler.`,
      remediation: [
        "Yönetilen kimliklere yalnızca iş yükünün gerektirdiği dar veri rollerini verin (ör. tek bir hesapta Storage Blob Data Reader); asla Owner veya Contributor vermeyin.",
        "Önce internete açık VM'leri yamalayın ve kapatın: uzaktan kod çalıştırma açığını aboneliğin denetimine çevirirler.",
      ],
      entry: (vm, roles, exposed) => `${vm}: ${roles}${exposed ? ", internetten erişilebilir" : ""}`,
    },
    riskyPrivileged: {
      title: "Hizmet sorumluları ve konuklar Azure aboneliklerini denetliyor",
      summary: (n) =>
        `${n} hizmet sorumlusu veya konuk kullanıcının bir abonelikte, yönetim grubunda veya kiracı kökünde Owner, Contributor ya da User Access Administrator rolü var. Gizli anahtarları ve ev kiracıları oturum açma politikalarınızın dışında.`,
      remediation: [
        "Otomasyonu dağıttığı kaynak gruplarıyla ve işe yarayan en dar rolle sınırlayın.",
        "İstemci gizli anahtarları yerine iş yükü kimlik federasyonu veya yönetilen kimlik kullanın; konuk erişimini erişim gözden geçirmeleriyle denetleyin.",
      ],
    },
    syncedOwners: {
      title: "Şirket içi hesaplar Azure aboneliklerinin sahibi",
      summary: (n) =>
        `Active Directory'den eşitlenen ${n} hesap abonelik kapsamında veya üstünde Owner ya da User Access Administrator. Active Directory'yi ele geçiren saldırgan bulutu da ele geçirir.`,
      remediation: ["Azure RBAC için oltalamaya dayanıklı MFA'lı, yalnızca bulutta olan yönetici hesapları kullanın.", "Ayrıcalıklı rolleri kalıcı değil, Privileged Identity Management ile uygun (eligible) yapın."],
    },
    manyOwners: {
      title: "Azure aboneliklerinde çok fazla Owner",
      summary: (n) => `${n} abonelikte Microsoft'un önerdiği en fazla üç doğrudan Owner atamasından fazlası var.`,
      remediation: ["Erişim vermesi gerekmeyen Owner'ları kaldırın; kaynakları yönetmek için Contributor yeterli.", "Kalanlar için Privileged Identity Management kullanın."],
      entry: (sub, n) => `${sub}: ${n} owner`,
    },
    openAdmin: {
      title: "Azure VM'lerinin yönetim ve veritabanı portları internete açık",
      summary: (n) =>
        `Genel IP'si olan ${n} sanal makineye ağ güvenlik grupları üzerinden (veya hiç NSG olmadan Basic genel IP ile) uzaktan yönetim ya da veritabanı portlarından internetten erişilebiliyor.`,
      remediation: [
        "Any veya Internet kaynağına izin veren kuralları kaldırın; yönetim için Azure Bastion veya tam zamanında (JIT) VM erişimi kullanın.",
        "Veritabanlarını özel adreslerde tutun ve özel uç noktalarla erişin.",
      ],
      entry: (vm, ports) => `${vm}: ${ports}`,
    },
    publicBlob: {
      title: "Depolama hesapları anonim blob erişimine izin veriyor",
      summary: (n) => `${n} depolama hesabında kapsayıcılar genel yapılabiliyor: URL'yi bilen herkes blobları oturum açmadan okuyabilir.`,
      remediation: ["Hesaplarda allowBlobPublicAccess'i false yapın ve yerleşik Azure Policy ile zorunlu tutun.", "Genel içeriği Azure Front Door veya bir CDN üzerinden sunun."],
    },
    storageNetwork: {
      title: "Her ağdan erişilebilen depolama hesapları",
      summary: (n) => `${n} depolama hesabı her ağdan bağlantı kabul ediyor: genel erişim açık ve güvenlik duvarı varsayılan olarak izin veriyor.`,
      remediation: ["Güvenlik duvarının varsayılan eylemini Deny yapıp yalnızca gereken ağlara izin verin ya da genel ağ erişimini kapatıp özel uç noktalar kullanın."],
    },
    storageTransport: {
      title: "Depolama hesapları şifresiz veya eski TLS bağlantılarını kabul ediyor",
      summary: (n) => `${n} depolama hesabı düz HTTP'ye veya 1.2'den eski TLS sürümlerine izin veriyor.`,
      remediation: ["Güvenli aktarımı (yalnızca HTTPS) zorunlu tutun ve en düşük TLS sürümünü 1.2 yapın."],
      entry: (account, http, tls) => `${account}: ${[http ? "HTTP'ye izin var" : "", /^TLS1_[01]$/i.test(tls) ? `en düşük ${tls.replace("_", ".")}` : ""].filter(Boolean).join(", ")}`,
    },
    vaultNetwork: {
      title: "Her ağdan erişilebilen anahtar kasaları",
      summary: (n) => `${n} anahtar kasası her ağdan bağlantı kabul ediyor. Çalınan bir belirteç gizli bilgileri her yerden okumaya yeter.`,
      remediation: ["Genel ağ erişimini kapatıp özel uç noktalar kullanın ya da güvenlik duvarının varsayılan eylemini Deny yapın."],
    },
    vaultPurge: {
      title: "Temizleme koruması olmayan anahtar kasaları",
      summary: (n) => `${n} anahtar kasası temizlenebilir: yeterli hakkı olan biri kasayı ve anahtarlarını saklama süresi dolmadan kalıcı olarak silebilir.`,
      remediation: ["Temizleme korumasını etkinleştirin (sonradan kapatılamaz), en azından şifreleme anahtarı tutan kasalarda."],
    },
    exposedVulnerable: {
      title: "İnternete açık Azure VM'i zafiyetli yazılım çalıştırıyor",
      summary: (n) =>
        `İnternetten erişilebilen ${n} sanal makine kritik, yüksek veya aktif olarak istismar edilen zafiyetleri olan yazılım çalıştırıyor (eşleştirmeyle bağlanan ajan SBOM'u).`,
      remediation: ["Önce bu VM'lerdeki zafiyetli paketleri yamalayın.", "O zamana kadar ağ güvenlik grubu kurallarını erişmesi gereken adreslerle daraltın."],
      entry: (vm, ids) => `${vm}: ${ids}`,
    },
  },
  gcp: {
    publicIam: {
      title: "IAM üzerinden herkese açık GCP kaynakları",
      summary: (n) =>
        `${n} kuruluş, klasör veya proje allUsers ya da allAuthenticatedUsers üyesine rol veriyor: internetteki herkes ya da herhangi bir Google hesabı olan herkes alttaki her şeyde bu role sahip.`,
      remediation: ["allUsers ve allAuthenticatedUsers üyelerini politikadan kaldırın.", "iam.allowedPolicyMemberDomains kuruluş politikasını (alan adıyla sınırlı paylaşım) zorunlu tutun."],
    },
    instanceIdentity: {
      title: "GCP sunucuları ayrıcalıklı hizmet hesaplarıyla çalışıyor",
      summary: (n) =>
        `${n} sunucu, cloud-platform kapsamıyla owner, editor veya IAM yönetici hakları olan bir hizmet hesabıyla çalışıyor. Sunucuda kod çalıştıran herkes belirteci meta veri sunucusundan alır.`,
      remediation: [
        "Her iş yüküne yalnızca gereken rolleri olan kendi hizmet hesabını verin ve varsayılan compute hizmet hesabından Editor rolünü kaldırın.",
        "Önce internete açık sunucuları yamalayın ve kısıtlayın.",
      ],
      entry: (instance, accounts, exposed) => `${instance}: ${accounts}${exposed ? ", internetten erişilebilir" : ""}`,
    },
    externalPrivileged: {
      title: "Kuruluşunuz dışındaki hesaplar GCP kaynaklarını denetliyor",
      summary: (n) =>
        `Kuruluşunuzun alan adları dışından ${n} kullanıcı veya grubun (ör. kişisel Gmail hesapları) owner, editor ya da IAM yönetici rolü var. Oturum açmaları ve ayrılışları sizin denetiminizde değil.`,
      remediation: ["Bunları kendi Cloud Identity veya Workspace alan adınızdaki hesaplarla değiştirin.", "Alan adıyla sınırlı paylaşımı (iam.allowedPolicyMemberDomains) zorunlu tutun."],
    },
    openAdmin: {
      title: "GCP sunucularının yönetim ve veritabanı portları internete açık",
      summary: (n) =>
        `Harici IP'si olan ${n} sunucuya VPC güvenlik duvarı kurallarıyla 0.0.0.0/0'dan uzaktan yönetim veya veritabanı portlarından erişilebiliyor (varsayılan ağın default-allow-ssh ve default-allow-rdp kuralları bunu yapar).`,
      remediation: ["Kuralları silin veya daraltın; yönetim için Identity-Aware Proxy TCP yönlendirmesini veya IAP ile OS Login'i kullanın.", "Veritabanlarını yalnızca iç adreslerde tutun."],
      entry: (instance, ports) => `${instance}: ${ports}`,
    },
    publicBuckets: {
      title: "Herkese açık Cloud Storage kovaları",
      summary: (n) => `${n} kova allUsers veya allAuthenticatedUsers üyesine erişim veriyor.`,
      remediation: ["Genel üyeleri kaldırın ve kovalarda ya da kuruluşta genel erişim engellemeyi (storage.publicAccessPrevention) zorunlu tutun."],
    },
    privilegedKeys: {
      title: "Ayrıcalıklı hizmet hesaplarının kullanıcı yönetimli anahtarları var",
      summary: (n) =>
        `Owner, editor veya IAM yönetici hakları olan ${n} hizmet hesabının indirilebilir anahtarı var. Sızan bir anahtar dosyası, silinene kadar bu hakları her yerden ve MFA olmadan verir.`,
      remediation: ["Anahtarları silin; yerine iş yükü kimlik federasyonu, bağlı hizmet hesapları veya kimliğe bürünme kullanın.", "iam.disableServiceAccountKeyCreation politikasını zorunlu tutun."],
    },
    impersonation: {
      title: "Üyeler bir projenin her hizmet hesabı gibi davranabiliyor",
      summary: (n) =>
        `${n} üyenin bütün bir projede, klasörde veya kuruluşta Service Account User, Token Creator ya da benzeri bir rolü var; bu yüzden oradaki ayrıcalıklılar dahil her hizmet hesabı gibi davranabilir.`,
      remediation: ["Bu rolleri proje yerine yalnızca gereken hizmet hesaplarında verin."],
    },
    defaultEditor: {
      title: "Varsayılan hizmet hesapları Editor rolünü koruyor",
      summary: (n) => `${n} varsayılan hizmet hesabı Google'ın otomatik verdiği Editor rolüne hâlâ sahip. Bu hesabı kullanan her VM veya App Engine uygulaması projede neredeyse her şeyi değiştirebilir.`,
      remediation: ["Varsayılan compute ve App Engine hizmet hesaplarından Editor rolünü kaldırın.", "Yeni projeler için iam.automaticIamGrantsForDefaultServiceAccounts politikasını zorunlu tutun."],
    },
    oldKeys: {
      title: "90 günden eski hizmet hesabı anahtarları",
      summary: (n) => `${n} kullanıcı yönetimli anahtar 90 günden eski.`,
      remediation: ["Anahtarları yenileyin ya da daha iyisi anahtarsız kimlik doğrulamayla değiştirin."],
      entry: (account, days) => `${account}: anahtar ${days} günlük`,
    },
    serialPort: {
      title: "GCP sunucularında etkileşimli seri konsol açık",
      summary: (n) => `${n} sunucuda etkileşimli seri konsol etkin; bu, güvenlik duvarı kurallarını atlayan bir giriş yolu.`,
      remediation: ["serial-port-enable değerini false yapın ve compute.disableSerialPortAccess politikasını zorunlu tutun."],
    },
    exposedVulnerable: {
      title: "İnternete açık GCP sunucusu zafiyetli yazılım çalıştırıyor",
      summary: (n) =>
        `İnternetten erişilebilen ${n} sunucu kritik, yüksek veya aktif olarak istismar edilen zafiyetleri olan yazılım çalıştırıyor (eşleştirmeyle bağlanan ajan SBOM'u).`,
      remediation: ["Önce bu sunuculardaki zafiyetli paketleri yamalayın.", "O zamana kadar güvenlik duvarı kurallarını erişmesi gereken adreslerle daraltın."],
      entry: (instance, ids) => `${instance}: ${ids}`,
    },
  },
  entra: {
    via: (group) => `${group} üzerinden`,
    synced: {
      title: "Şirket içi hesaplar ayrıcalıklı Entra ID rollerine sahip",
      summary: (n) =>
        `Active Directory'den eşitlenen ${n} hesap ayrıcalıklı Entra ID rollerine sahip. Şirket içi hesabı ya da dizinin kendisini ele geçiren, bulut kiracısını da yönetir.`,
      remediation: [
        "Ayrıcalıklı Entra ID rollerini yalnızca bulut hesaplarına verin, eşitlenen hesaplara asla vermeyin.",
        "Tam zamanında etkinleştirme için Privileged Identity Management (PIM) kullanın ve bu roller için kimlik avına dayanıklı MFA zorunlu tutun.",
        "Entra Connect sunucusunu Tier 0 olarak ele alın.",
      ],
    },
    sp: {
      title: "Hizmet sorumluları ayrıcalıklı Entra ID rollerine sahip",
      summary: (n) =>
        `${n} hizmet sorumlusu ayrıcalıklı dizin rollerine sahip. Gizli anahtarlarından ya da sertifikalarından birine sahip olan veya yenisini ekleyebilen herkes, bu rolle ve MFA olmadan işlem yapar.`,
      remediation: [
        "Rolü kaldırın ya da uygulamanın ihtiyaç duyduğu en dar Microsoft Graph izniyle değiştirin.",
        "Uygulamanın ve hizmet sorumlusunun sahiplerini ve bunlara kimlik bilgisi ekleyebilenleri gözden geçirin.",
        "İstemci gizli anahtarları yerine sertifika veya yönetilen kimlik kullanın ve bunları düzenli değiştirin.",
      ],
    },
    owners: {
      title: "Ayrıcalıklı uygulamaların sahipleri onlar adına işlem yapabilir",
      summary: (n) =>
        `Ayrıcalıklı rollere sahip uygulama veya hizmet sorumlularının ${n} sahibi var. Bir sahip gizli anahtar ekleyip uygulama olarak oturum açabilir; yani sahiplik, rolün kendisi kadar güçlüdür.`,
      remediation: [
        "Ayrıcalıklı uygulamalardan sahipleri kaldırın; bunları yönetici rolleriyle yönetin.",
        "Bu uygulamalara yeni kimlik bilgisi eklendiğinde uyarı üretin.",
      ],
      entry: (owner, target, roles) => `${owner}, ${target} uygulamasının sahibi (${roles})`,
    },
    guests: {
      title: "Konuk kullanıcılar dizin rollerine sahip",
      summary: (n) =>
        `Başka kuruluşlardan ${n} konuk kullanıcı Entra ID dizin rollerine sahip. Oturum açmaları ve MFA'ları sizin değil, kendi kiracılarının denetimindedir.`,
      remediation: [
        "Konuklardan dizin rollerini kaldırın ya da yerlerine sizin yönettiğiniz üye hesaplar kullanın.",
        "Bir iş ortağının yönetici erişimine ihtiyacı varsa GDAP veya sizin MFA politikanıza tabi özel bir hesap kullanın.",
      ],
    },
    globalAdmins: {
      title: "Çok fazla Global Administrator",
      summary: (n) =>
        `${n} kullanıcı Global Administrator. Microsoft beşten az, bunların ikisinin yalnızca bulutta tutulan acil durum (break-glass) hesabı olmasını önerir.`,
      remediation: [
        "Günlük yönetimi daha dar rollere (User, Exchange, Security Administrator…) taşıyın.",
        "Kalan Global Administrator hesaplarını kalıcı atama yerine PIM ile uygun (eligible) yapın.",
      ],
    },
    disabled: {
      title: "Devre dışı hesaplar hâlâ ayrıcalıklı rollere sahip",
      summary: (n) =>
        `Devre dışı ${n} hesap hâlâ ayrıcalıklı Entra ID rollerine sahip. Birinin yeniden etkinleştirilmesi, yanlışlıkla ya da bu hakka sahip bir saldırgan tarafından, rolü anında geri getirir.`,
      remediation: ["Hesap devre dışı bırakıldığında rol atamalarını da işten ayrılma sürecinin parçası olarak kaldırın."],
    },
  },
  daCount: {
    title: "Çok fazla Domain Admins üyesi",
    summary: (n) =>
      `${n} hesap (dolaylı üyelikler dahil) Domain Admins üyesi. Her biri, etki alanının tamamen ele geçirilmesine giden doğrudan bir yoldur.`,
    remediation: [
      "Domain Admins üyeliğini birkaç acil durum (break-glass) ve tier-0 hesabıyla sınırlandırın.",
      "Toptan DA üyeliği yerine belirli hakları delege edin.",
    ],
  },
  privPwd: {
    title: "Parolasının süresi dolmayan ayrıcalıklı hesaplar",
    summary: (n) => `${n} ayrıcalıklı hesabın parolası hiç değiştirilmiyor.`,
    remediation: [
      "Ayrıcalıklı hesaplardan 'Password never expires' seçeneğini kaldırın veya bu hesapları akıllı kart / MFA ile koruyun.",
      "Mevcut parolaları değiştirin.",
    ],
  },
  pwdNotReqd: {
    title: "Boş parola kullanmasına izin verilen hesaplar",
    summary: (n) => `${n} hesapta PASSWD_NOTREQD bayrağı ayarlı.`,
    remediation: [
      "PASSWD_NOTREQD bayrağını kaldırın (Set-ADUser -PasswordNotRequired $false) ve bir parola belirleyin.",
    ],
  },
  staleAccounts: {
    title: "90 günden uzun süredir kullanılmayan etkin hesaplar",
    summary: (n) => `${n} etkin hesap 90 günden uzun süredir oturum açmadı.`,
    remediation: [
      "Kullanılmayan hesapları devre dışı bırakın ve bir bekleme süresinden sonra silin.",
    ],
  },
  laps: {
    title: "LAPS kullanmayan bilgisayarlar",
    summary: (n) =>
      `${n} bilgisayar LAPS kullanmıyor; yerel yönetici parolaları büyük olasılıkla ortak.`,
    remediation: [
      "Yerel yönetici parolalarını otomatik değiştirmek için Windows LAPS'ı dağıtın.",
    ],
  },

  daOnVulnerable: {
    title:
      "İstismar edilebilir zafiyet içeren makinelerde Domain Admin oturumları",
    summary: (machines, kev) =>
      `Domain Admins üyelerinin, ${kev ? "CISA KEV listesinde yer alan (gerçek saldırılarda kullanılan)" : "önem derecesi yüksek veya kritik"} zafiyetler içeren ${machines} makinede açık oturumu var. ` +
      "Bunlardan birini istismar eden saldırgan, önbellekteki Domain Admin kimlik bilgilerini elde eder: bu, tüm etki alanına giden doğrudan bir yoldur.",
    remediation: [
      "Önce bu makineleri yamalayın: bir giriş noktasını tier-0 kimlik bilgileriyle bir araya getiriyorlar.",
      "Domain Admins oturumlarını kapatın ve üye makinelerde ayrıcalıklı oturum açmayı engelleyin (katmanlı yönetim, PAW).",
      "Kimlik bilgileri önbelleğe alınmasın diye ayrıcalıklı hesapları 'Protected Users' grubuna ekleyin.",
    ],
  },
  dcExposed: {
    title:
      "Açık servisleri veya bilinen zafiyetleri olan etki alanı denetleyicileri",
    summary: (n) =>
      `${n} etki alanı denetleyicisi riskli servisler üzerinden erişilebilir durumda veya yüksek önem dereceli zafiyetler içeriyor. Ele geçirilen bir etki alanı denetleyicisi, ele geçirilmiş bir etki alanı demektir.`,
    vulns: (n) => `${n} yüksek/kritik zafiyet`,
    remediation: [
      "Etki alanı denetleyicilerinde dizin, DNS veya Kerberos trafiği için gerekmeyen her servisi kapatın ya da güvenlik duvarıyla engelleyin.",
      "Etki alanı denetleyicilerini mümkün olan en kısa bakım penceresinde yamalayın.",
      "Etki alanı denetleyicilerinin yönetimine yalnızca ayrıcalıklı erişim iş istasyonlarından (PAW) izin verin.",
    ],
  },
  delegationExposed: {
    title: "Kısıtlamasız delegasyon için güvenilen, erişime açık makineler",
    summary: (n) =>
      `${n} makine, kendisinde kimlik doğrulayan herkesin Kerberos biletlerini önbelleğe alıyor ve aynı zamanda riskli ağ servislerini erişime açıyor. Birinin ele geçirilmesi, orada oturum açan her kimliğin ele geçirilmesi demektir.`,
    remediation: [
      "Kısıtlamasız delegasyon yerine kısıtlı veya kaynak tabanlı delegasyon kullanın.",
      "Altyapı görünümünde listelenen açık servisleri kapatın.",
    ],
  },

  copyleft: {
    title: "Güçlü copyleft lisanslar kullanılıyor",
    summary: (n) =>
      `${n} paket, dağıtıldığında veya hizmet olarak sunulduğunda kaynak kodunuzu yayımlamanızı gerektirebilecek (A)GPL / SSPL türü lisanslar taşıyor.`,
    remediation: [
      "Bu paketlerin nasıl bağlandığını ve dağıtıldığını hukuk ekibinizle gözden geçirin.",
      "Yükümlülükler karşılanamıyorsa izin verici lisanslı alternatiflerle değiştirin.",
    ],
  },
  noLicense: {
    title: "Lisans bilgisi olmayan paketler",
    summary: (n, total, percent) =>
      `Toplam ${total} paketten ${n} tanesinin (%${percent}) beyan edilmiş veya belirlenmiş lisansı yok.`,
    remediation: [
      "SBOM'ları, tam meta veri içeren derleme çıktılarından üretin (kilit dosyaları, paket bildirimleri).",
      "Kurum içi ve projeye gömülü paketlerin lisanslarını elle tanımlayın.",
    ],
  },

  coverage: {
    title: "Ajanı olmayan etki alanı bilgisayarları",
    summary: (n, total) =>
      `Etki alanındaki toplam ${total} bilgisayar arasından etkin durumdaki ${n} tanesi, rapor gönderen bir ajanla eşleştirilemedi; yazılımları ve zafiyetleri bilinmiyor.`,
    remediation: [
      "Sunuculardan ve etki alanı denetleyicilerinden başlayarak bu bilgisayarlara ajan dağıtın.",
      "Ajan zaten çalışıyorsa host adının Active Directory'deki bilgisayar adıyla eşleştiğini kontrol edin.",
    ],
  },
  staleDevices: {
    title: "Rapor göndermeyi bırakan cihazlar",
    summary: (n) =>
      `${n} cihaz 7 günden uzun süredir yeni veri göndermedi; bunlara ait bulgular güncel olmayabilir.`,
    remediation: [
      "Ajan servisinin çalıştığını ve hub'a erişebildiğini kontrol edin.",
      "Kullanımdan kaldırılan cihazlar graftan silinebilir.",
    ],
  },
};
