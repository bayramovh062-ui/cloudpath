# CloudPath — 3 dəqiqəlik demo ssenarisi

Universitet təqdimatı üçün praktiki ssenari. Ümumi vaxt: ~3 dəqiqə.
Hamısı mövcud funksionallıq üzərində işləyir; tam offline rejimdə, sintetik
datalarla göstərilir. Canlı internet tələb olunmur (QR-Guard offline rejimdə).

Əvvəlcədən hazırlıq: backend (`uvicorn api:app --port 8000`) və frontend
(`npm run dev`, http://localhost:5173) işlək vəziyyətdə olsun. Brauzerdə
localhost:5173 açıq olsun.

---

## 1. Giriş (~20 saniyə)

- **Səhifə:** `http://localhost:5173/` (Ana səhifə)
- **Hərəkət:** Başlanğıc ekranını göstərin.
- **Gözlənilən:** "Oğurlanmış girişdən bulud hesabının ələ keçirilməsinə qədər yol"
  başlığı, fayl yükləmə sahəsi (real açar yükləməmə xəbərdarlığı ilə) və 14 nümunə ssenari kartı (A–O).
- **Replik:**
  > «Bu gün CloudPath-i təqdim edirəm — iki qatlı müdafiə sistemi. Birinci
  > qat saxta QR kodları saxlayır, ikinci qat isə hücumçu artıq daxil olsa belə,
  > bulud hesabında nə qədər irəli gedə biləcəyini göstərir, düzəldir və
  > düzəlişi sübut edir.»

## 2. Problem (~20 saniyə)

- **Səhifə:** eyni ana səhifə.
- **Hərəkət:** Nümunə ssenari kartlarını göstərin (A, B, C).
- **Gözlənilən:** Hər kartın altında sintetik ssenarinin təsviri.
- **Replik:**
  > «Problem budur: hücumçu phishing ilə giriş məlumatı oğurlayır — 2026-cı ildə
  > QR fişinq sürətlə artır. Sonra AWS hesabında hər icazə təkbaşına zərərsiz
  > görünür, amma birlikdə Administrator hüququna aparan yol yaradır. Bizim
  > alət bu yolları avtomatik tapır — üstəlik, bəzi tapıntılar (məsələn, ictimai
  > S3 bucket və ya IMDSv1) avtomatik düzəlmir, manual müdaxilə tələb edir —
  > bunu gizlətmirik.»

## 3. Ssenari seçimi / yükləmə (~20 saniyə)

- **Səhifə:** ana səhifə → «A» kartında **«Aç»** düyməsi.
- **Hərəkət:** «Aç» basın (və ya öz IAM JSON faylınızı sürüşdürüb atın).
- **Gözlənilən:** `/analiz` səhifəsinə keçid, analiz avtomatik başlayır.
- **Replik:**
  > «Burada ixrac edilmiş IAM konfiqurasiyasını yükləyirik — real AWS açarı
  > lazım deyil, sistem tam offline işləyir. Hazırda sintetik «A» ssenarisini
  > açıram: təkcə oxuma hüquqludeveloperdir, lakin Lambda funksiyasının kodunu
  > dəyişə bilir.»

## 4. Tapıntılar və risk balı (~30 saniyə)

- **Səhifə:** `/analiz` — yuxarı panel.
- **Hərəkət:** Stat kartlarını göstərin: Risk balı, Tapıntı, İstifadəçi, Rol.
- **Gözlənilən:** Risk balı **10**, 1 tapıntı; altında izah mətni
  («Risk balı 0 = bilinən 16 qaydaya görə yol tapılmadı…»).
- **Replik:**
  > «Alət bir kritik tapıntı tapdı: «dev-ali» istifadəçisi administrator deyil,
  > amma admin rolu ilə işləyən Lambda funksiyasının kodunu dəyişə bilir.
  > Risk balı 10 — kritik tapıntı. Balın altında vacib qeyd var: sıfır bal belə
  > hesabın təhlükəsiz olduğu demək deyil.»

## 5. Hücum qrafı (~25 saniyə)

- **Səhifə:** `/analiz` — «İcazə və Hücum Yolu Qrafiki» bölməsi.
- **Hərəkət:** Qrafı göstərin, qırmızı zənciri izah edin.
- **Gözlənilən:** İstifadəçi → Lambda funksiyası → admin rolu → Administrator
  qırmızı hücum yolu; boz xətlər normal icazələr; leqenda.
- **Replik:**
  > «Qraf kim nəyə çata bildiyini göstərir: istifadəçidən funksiya koduna,
  > oradan admin roluna, oradan Administrator statusuna. Qırmızı zəncir aktiv
  > hücum yoludur.»

## 6. Tapıntı kartı (~20 saniyə)

- **Səhifə:** `/analiz` — sağ panel, tapıntı kartı.
- **Hərəkət:** Kartı açın: hekayə mətni, «Düzəliş:» tövsiyəsi, «Guardrail
  siyasəti» detallarını genişləndirin.
- **Gözlənilən:** Azərbaycan dilində addım-addım izah + hazır Deny siyasəti JSON-u.
- **Replik:**
  > «Hər tapıntının Azərbaycan dilində sadə izahı var və ən vacibi — hazır
  > düzəliş siyasəti. Təsadüfən CI prosesini sındırmamaq üçün əlavə xəbərdarlıq
  > da yazılıb.»

## 7. Hücum təkrarı (Replay) (~40 saniyə)

- **Səhifə:** tapıntı kartında **«Hücumu təkrar göstər»** → `/replay/f1`.
- **Hərəkət:** Animasiya ilə addımları keçin («Növbəti addım», sürəti dəyişin).
- **Gözlənilən:** 3 addım: kod yenilənməsi → rol icrası → admin ələ keçirmə;
  addım progressbar-u; sol paneldə izah.
- **Replik:**
  > «İndi ən vacib hissə: hücum yolunu addım-addım animasiya ilə göstəririk.
  > Hücumçu kodu dəyişir, funksiya admin rolu ilə işləyir, hesab ələ keçirilir.
  > Bu, texniki olmayan dinləyici üçün də anlaşılandır.»

## 8. Düzəliş və yenidən yoxlama (~40 saniyə)

- **Səhifə:** `/replay/f1` və ya `/analiz` → **«Düzəlt və yenidən yoxla»**.
- **Hərəkət:** Düyməni basın → `/duzelis` səhifəsi açılır.
- **Gözlənilən:** «1 hücum yolu bağlandı»; Risk balı **10 → 0**; tətbiq olunan
  `cloudpath-guardrail` Deny siyasətinin JSON-u; hər iki tərəfin qrafı.
- **Replik:**
  > «Düzəliş düyməsi guardrail siyasətini tətbiq edir və eyni analizi yenidən
  > işlətməklə sübut edir: yol bağlandı, risk balı 10-dan 0-a düşdü. Bu, sadəcə
  > 'siyasət yazdıq' demək deyil — alət yolun həqiqətən yox olduğunu yoxlayır.»

## 9. Digər ssenarilər (~30 saniyə — istəyə bağlı)

- **Səhifə:** `/analiz`-dən çıxıb ana səhifədə «D» ssenarisini açın (AssumeRole zənciri).
- **Gözlənilən:** 2 tapıntı — «deploy-user» istifadəçisi deploy rolunu assume edir,
  funksiya admin rolu ilə işləyir; risk balı 10 → 0.
- **Əlavə (istəyə bağlı):** «B» — 3 tapıntı, 20 → 0; «J» və ya «L» — manual
  remediation nümunəsi: «Düzəlt» basıldıqda tapıntı açıq qalır, uydurma Deny
  tətbiq olunmur; «C» təmiz çıxmalıdır.
- **Replik:**
  > «Digər ssenaridə bir neçə fərqli yüksəlmə yolu var — hamısı tapılır və
  > hamısı düzəlişdən sonra bağlanır. «C» ssenarisi isə düzgün qurulub və
  > alət yanlış müsbət vermir.»

## 10. QR-Guard (~30 saniyə)

- **Səhifə:** naviqasiyada **«QR-Guard»** → `http://localhost:5173/qr-guard`.
- **Hərəkət:** «Link yapışdır» tabında şübhəli linki daxil edin və «Yoxla» basın.
- **Gözlənilən:** Risk balı (məs. 75/100), «Açma!» qərarı, təhlükəsizlik
  yoxlamalarının siyahısı, sadə Azərbaycan dili izahı. Səhifə heç vaxt açılmır.
- **Replik:**
  > «Birinci qat giriş nöqtəsini qoruyur: QR koddakı linki səhifəni açmadan
  > yoxlayır — brend təqlidi, domen yaşı, yönləndirmə zənciri. Burada saxta
  > «AWS login» linki tutuldu: risk 75 bal, qərar — açma.»

## 11. Nəticələr və yekun (~15 saniyə)

- **Səhifə:** naviqasiyada **«Nəticələr»** → `/netice`.
- **Gözlənilən:** Ssenari A–O cədvəli: tapılan yollar, əvvəl/sonra risk
  balları, «yol bağlandı», gözlənilən/əsl nəticə uyğunsuzluqları; QR-Guard test
  nəticələri (20/20 benign, 20/20 şübhəli).
- **Replik:**
  > «Yekun: CloudPath hücumçunun yolunu tapır, izah edir, düzəldir və düzəlişi
  > sübut edir — tam offline, real açar tələb etmədən. Təşəkkür edirəm.»

---

## Qeydler

- Demo tam offline işləyə bilər; `live` rejimi yalnız Presentation zamanı
  aktivdirsə domen yaşı dəqiqləşər (public deployment-də `ALLOW_LIVE=0`).
- Phase G ilə tapıntılar filtr/qruplaşdırma, JSON/Markdown hesabat ixracı və
  əvvəl/sonra siyasət fərqi ilə birlikdə göstərilə bilər (istəyə bağlı, vaxt qalsa).
- Vaxt əgər darıxdırsa, 9-cu bölməni (D/B/C ssenariləri) atlamaq olar.
