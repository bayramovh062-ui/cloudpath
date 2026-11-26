# CloudPath: plan

Müsabiqə: BEU Kiberinnovasiya (qeydiyyat 5 dekabr, təqdim 14 dekabr, final 16 dekabr 2026). Fərdi iştirak.

## Həcm

**Mütləq (MVP)**
- CloudPath: IAM JSON → qraf → hücum yolları → hazır düzəliş → əvvəl/sonra risk balı
- QR-Guard (minimal): QR oxuma → link çıxarma → açmadan yoxlama → Azərbaycan dilində izah
- Qrafik interfeys və 3 dəqiqəlik demo

**Vaxt qalsa:** IMDSv1 və ictimai S3 yoxlamaları, Lambda env-də açar axtarışı, düzəliş fayllarının endirilməsi

**Kəsilənlər:** canlı AWS qoşulması, sandbox/screenshot müqayisəsi, imzalı QR, Telegram botu

## Qaydalar (CloudPath)

Əvvəl bu 6:
1. `lambda:UpdateFunctionCode` + admin rollu Lambda (Sysdig 2026 hadisəsinin yolu)
2. `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`
3. `iam:PutUserPolicy`
4. `iam:AttachUserPolicy` / `iam:AttachRolePolicy`
5. `iam:CreatePolicyVersion` + `iam:SetDefaultPolicyVersion`
6. `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole`

Sonra: `iam:CreateAccessKey`, `iam:UpdateLoginProfile`, `iam:AddUserToGroup`.

## Test ssenariləri (sintetik)

- A: ReadOnly + Lambda kodunu dəyişmək + admin Lambda rolu (HAZIRDIR)
- B: `iam:PutUserPolicy` icazəsi olan developer
- C: düzgün qurulmuş hesab (yalançı həyəcan yoxlaması)

Nəticə cədvəli: ssenari / gözlənilən yol / tapılan yol / düzəlişdən sonra qalan. Rəqəmləri olduğu kimi yaz.

## QR-Guard

- QR oxuma: opencv / pyzbar
- Yoxlama səhifəni açmadan: yönləndirmə zənciri (max 5, timeout, JS yoxdur), daxili IP bloku (SSRF), domen yaşı (RDAP), homoqraf və brend təqlidi
- Risk balı + Azərbaycan dilində izah
- Test datası: ~20 təhlükəsiz + ~20 şübhəli link (şübhəliləri yalnız mətn kimi analiz et, açma)

## Cədvəl

| Tarix | İş |
|---|---|
| 27-29 noyabr | Repo, struktur, fixture A, parser (HAZIR). Qeydiyyat formasını göndər |
| 30 noyabr - 4 dekabr | Qraf, 6 qayda, düzəliş generatoru, risk balı, fixture B və C |
| 5-7 dekabr | Frontend: qraf, tapıntı kartları, əvvəl/sonra |
| 8-10 dekabr | QR-Guard backend və səhifəsi, test datası |
| 11-12 dekabr | İnteqrasiya, nəticə cədvəli, README, rəsmi DOCX şablonu |
| 13 dekabr | Dondur (yeni funksiya yox). Demo video, slaydlar. Təqdim et |
| 14 dekabr | Ehtiyat gün (son tarix) |
| 15-16 dekabr | Demo məşqi və final |

Dekabrın 8-nə qədər CloudPath işləmirsə, QR-Guard-ı kiçik giriş modulu kimi saxla və vaxtı CloudPath-a ver.

## Münsiflər üçün cavablar

- "Prowler/PMapper var": onlar texniki hesabat/qraf verir; biz hücum hekayəsi + hazır düzəliş + düzəlişdən sonra yoxlama + Azərbaycan dilində izah veririk.
- "Real hesabda yoxlanıb?": xeyr, sintetik və lab ssenariləri üzərində. Bu, bilərəkdən offline və təhlükəsiz dizayndır.
- "Niyə QR?": QR fişinq 2026-da sürətlə artır və giriş oğurlamağın əsas yollarından biridir; CloudPath giriş oğurlansa belə zərəri məhdudlaşdırır.

## Qeydiyyatdan sonra soruşulacaqlar

Təqdimat formatı (kod, demo, sənəd), 14 dekabrda nə yüklənir, qiymətləndirmə meyarları.

## Növbəti addım

`graph.py` və `rules/lambda_code_update.py`: ssenari A-dakı yolu (dev-ali → report-generator → lambda-admin-role) tapan qayda və onun testi.
