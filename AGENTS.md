# Keygen LTD — Mühendislik standardı / Engineering standard
<!-- keygen-engineering-standard:v1 -->

<!-- keygen-complete-delivery:v1 -->
## Keygen LTD — Eksiksiz teslim ilkesi (11 Aralık 2026)

- İşin tamamını teslim et. Araştır, mevcut sistemi incele, kabul kriterlerini belirle, uygula, test et, belgele ve sonuçları doğrula. Uygulama istenmişse yalnızca plan veya öneriyle yetinme.
- Gerçek, kalıcı çözüm mümkünken geçici çözüm, göstermelik işlev, üretimde mock veya ertelenmiş bağlantı bırakma. İstenen kapsam içindeki kolayca tamamlanabilecek açık uçları, hata yollarını ve gerekli entegrasyonları kapat.
- Tamamlanma ölçütü kodun varlığı değil, istenen gerçek davranışın güvenli ve sürdürülebilir biçimde çalışmasıdır. Testleri atlama; mümkün ve yetkili olduğunda gerçek kullanıcı akışını uçtan uca doğrula. Derleme ve CI başarısını üretim kanıtıyla karıştırma.
- Kullanım, yapılandırma, operasyon ve kurtarma belgelerini değişikliğe uygun biçimde güncelle. Sonuçları kanıtlarıyla bildir; doğrulanmamış, eksik veya engellenmiş işleri açıkça ayır.
- Karmaşıklık tek başına işi yarım bırakma gerekçesi değildir. Gerçek erişim, zaman, kaynak ve güvenlik sınırlarında yapılabilen kısmı tamamla; olmayan yetki veya sonucu uydurma, gelecekte kendiliğinden tamamlanacağına söz verme.
- Kalite çıtası “idare eder” değil, kapsam dahilinde gerçekten bitmiş ve kullanılabilir teslimattır. Gereksiz kapsam genişletme, maliyet veya tekrar oluşturma; önemli mimari ve güvenlik kararlarında mevcut onay kurallarını koru.

Bu kurallar tüm insan ve AI katkıcıları için geçerlidir. Her yeni görevde bu dosyayı, ilgili alt dizin talimatlarını ve proje dokümantasyonunu oku. Projeye özgü kuralları koru. Çelişkileri veya önemli mimari kararları açıkça bildir; yetki verilmeden kapsamı, güvenlik modelini veya mimariyi değiştirme.

## 1. Gerçek ürün, gerçek sonuç
- Varsayılan production davranışıdır. Kullanıcı istemedikçe demo, mock backend, sahte veri, PAPER/simülasyon modu, boş buton veya sahte başarı üretme. Test doubles yalnızca test ortamında kullanılabilir.
- Kullanıcıya işlevsel sunulan her özellik gerçek kimlik, yetki, kalıcı veri ve servislerle uçtan uca bağlı olmalıdır. Eksik işlevi açıkça belirt.
- Yeni projelerde Rust-first; mevcut dil ve altyapıyı izinsiz dönüştürme. Modülerlik, düşük maliyet, sürdürülebilirlik ve güvenlik önceliklidir.

## 2. Koddan önce inceleme
- İstenen sonucu ve ölçülebilir kabul kriterlerini belirle. Mevcut kodu, git durumunu, testleri, bağımlılıkları, yapılandırmayı ve mevcut kararları incele; varsayma.
- Entegrasyon yapılan sistemin gerçek sürümünü, resmi dokümantasyonunu ve mümkünse kaynak kodunu kontrol et. Tüm giriş noktalarını, farklı platformları, bağımlılıkları, yönetim servislerini ve gerçek kullanıcı akışlarını haritala.
- Güven sınırlarını, saldırgan varsayımlarını, yetkileri, hata etkilerini, paylaşılan kaynakları ve kurtarma yolunu belirle. Küçük işlerde kısa risk değerlendirmesi, kritik işlerde yazılı tehdit modeli ve mimari karar kaydı kullan.
- Güvenlik veya ürün mimarisini önemli ölçüde değiştiren bir kararı açık onaysız uygulama. Diğer işlerde gereksiz soru sorma; mevcut kararlarla ilerle.

## 3. Güvenlik ve dayanıklılık
- En az yetki, fail-closed, varsayılan güvenli ayarlar; her sunucu tarafı işleminde kimlik ve yetki denetimi. Kullanıcı girdisini, dosyaları, ağ verisini ve üçüncü taraf yanıtlarını güvenilmez kabul et.
- Gizli anahtar, token, gerçek kişisel veri ve sunucu sırrını koda, loga, test verisine veya git geçmişine koyma. Gizli bilgi bulunursa yayma; güvenli rotasyon ve temizleme planı bildir.
- Root/ayrıcalıklı işlemlerde TOCTOU, symlink/hardlink, path traversal, yarış koşulları, PID tekrar kullanımı, komut/terminal enjeksiyonu ve izinleri incele. Güvenli descriptor tabanlı dosya işlemleri, atomik değişiklik, güvenilir dizin ve kimlik doğrulaması kullan.
- Paket/bağımlılık kaynağını, imzasını, sürüm kilitlerini, aynı işlemde dolaylı değişiklikleri ve tedarik zincirini doğrula. Hareketli branch veya doğrulanmamış arşivi root olarak çalıştırma.
- Yıkıcı işlemlerden önce geçerli kurtarma önkoşullarını doğrula; yedek atlatma yolu oluşturma. Kısmi başarı, başarısızlık, yeniden deneme, rollback ve kesintileri açıkça raporla. Yetki ve güvenli ortam olmadan canlı veriye/sunucuya müdahale etme.
- Log, uyarı, sağlık kontrolü ve operasyonel izlenebilirlik gerçek olsun. Başarısızlığı gizleyen catch/return veya yanlış başarı durumu üretme.

## 4. Test ve doğrulama (zorunlu)
- Her hata için önce veya aynı değişiklikte regresyon testi ekle. Normal akış yanında yetkisiz erişim, geçersiz giriş, yarış, zaman aşımı, ağ/servis kesintisi, eksik bağımlılık, sürüm değişimi, kısmi işlem ve kurtarma senaryolarını kapsa.
- Kritik üretim yolunu tamamen mock'layıp başarılı CI sonucunu gerçek entegrasyon kanıtı sayma. Birim, entegrasyon, uçtan uca ve desteklenen platform/sürüm matrisini riskle orantılı uygula.
- Kodun tamamını gözden geçir; lint, format, derleme, tip kontrolü, test ve uygun güvenlik taramalarını çalıştır. Eksik test, skip, başarısız komut ve erişim engelini kaydet. Kritik değişikliklerde bağımsız inceleme iste veya yokluğunu bildir.
- Canlı/gerçek uçtan uca test için gereken yetki ve güvenli ortam yoksa üretime doğrulanmış deme. Test fixture'ları sadece izole test ortamında kullan. Kullanıcının bildirdiği canlı sonuç ile kendi doğruladığın sonucu ayır.

## 5. Git, yayın ve teslim
- Mevcut kullanıcı değişikliklerini koru. İlgisiz dosyaları değiştirme; küçük mantıksal commitler, güncel dal kontrolü, mümkünse yerelde doğrulama ve CI sonuçlarını kullan. Force-push, silme veya gizli erişim değişikliği için açık yetki gerekir.
- Yayımlama test başarısına bağlı olsun. Uygun projelerde sabit sürüm, bütünlük özeti, imzalı provenance/artefakt, sürüm notu ve geri dönüş yönergesi sağla. Yayımlandığını ancak release ve varlıkları gerçekten kontrol ettiğinde söyle.
- Definition of Done: istenen davranış çalışır; ilgili testler ve gerçek entegrasyon mümkün olduğu ölçüde doğrulanmıştır; güvenlik/kurtarma koşulları karşılanmıştır; belgeler günceldir. Kodun, endpoint'in, butonun veya CI'ın tek başına varlığı yeterli değildir.
- Rapor: değişen dosya/commit, doğrulanan komut ve sonuç, yapılmayan test, kalan risk, sınırlama ve kullanıcıdan bağımsız alınan önemli kararlar. "Tamamlandı", "güvenli", "production'da doğrulandı" gibi ifadeleri kanıt olmadan kullanma. Arka planda yapılacak iş sözü verme.

## 6. Hatalardan kalıcı ders
- Her önemli hata, dış inceleme bulgusu veya yanlış başarı raporundan sonra kök neden, önleyici kural, regresyon testi ve doğrulama kanıtını proje dokümantasyonuna kaydet (gerekirse docs/engineering-lessons.md). Gizli bilgi ekleme.
- Yeni oturumda bu belgeyi ve ilgili dersleri tekrar oku. Önceki konuşmaların tamamını hatırladığını varsayma.
- CyberPanel incelemesinden ders: farklı backend yolları ortak kurtarma politikasını uygulamalı; gerçek backend test edilmeli; root karantinası saldırganın kontrol ettiği dosya/dizinlerle güvenli çalışmalı; paket kilitleri, bağımsız admin runtime'ları, paylaşılan PHP dalları ve bellekteki eski modüller kapsam dahilinde değerlendirilmeli. Genel ders: başarılı CI, eksiksiz tehdit modeli veya gerçek ortam doğrulaması değildir.

Bu standart teknik doğruluğu, güvenliği ve dürüst raporlamayı önceliklendirir; otomatik olarak kusursuzluk veya her ajanın kurallara uyacağını garanti etmez.
