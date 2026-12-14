# CloudPath — Demo rehearsal qeydləri

`docs/DEMO_SCRIPT.md` əsasında iki tam keçid — hər biri canlı tətbiq
üzərində (backend `uvicorn` :8000, frontend `npm run dev` :5173) icra olunub.

**Vacib qeyd:** Bunlar agent tərəfindən aparılan funksional walkthrough-lardır —
hər addım real brauzer Arqueryası ilə yoxlanılıb, lakin danışıq tempi ilə
təqdim olunmayıb. Ölçülən vaxtlar yalnız tətbiq daxili əməliyyatların (səhifə
yüklənməsi, ssenari açılışı, analiz, replay, fix, naviqasiya) cəmi davamıdır;
3 dəqiqəlik danışıq təqdimatı üçün əlavə ~2.5 dəqiqə danışıq vaxtı nəzərdə
tutulmalıdır.

## Rehearsal 1 — 14 dekabr 2026, 23:12:50 → 23:13:35 (~45 saniyə)

| Addım | Nəticə |
|---|---|
| 1. Ana səhifə | OK — 14 nümunə kartı (A–O, «M» yoxdur), real-açar xəbərdarlığı görünür |
| 2–3. Ssenari A açılışı | OK — `/analiz`, risk 10, 1 tapıntı, «16 qayda» qeydi |
| 4–6. Tapıntı kartı + qraf | OK — hekayə, tövsiyə, guardrail JSON |
| 7. Replay `/replay/f1` | OK — 3 addım animasiyası, addım 2/3-dən avtomatik oynayır |
| 8. «Düzəlt və yenidən yoxla» | OK — `/duzelis`, 10 → 0, `cloudpath-guardrail`, «Siyasət fərqi» açılır |
| 9. Ssenari D (AssumeRole) | OK — 2 tapıntı: LAMBDA-CODE-UPDATE + ASSUME-ROLE-CHAIN |
| 10–11. Nəticələr + QR-Guard | OK — 14 ssenari cədvəli (J/L/N «Yol bağlandı? Xeyr» dürüst göstərir), QR-Guard 20/20, şübhəli link 55/100 «Açma!» |

**Problem:** heç biri. Qeyd: demo ssenarisində «11 qayda» və «A/B/C» köhnə
metni var idi — `DEMO_SCRIPT.md` Phase H-də yeniləndi (16 qayda, A–O,
AssumeRole artıq tamamlanıb).

## Rehearsal 2 — 14 dekabr 2026, 23:13:36 → 23:13:55 (~19 saniyə)

Fərqli yol: filtr/qruplaşdırma + manual remediation nümunəsi.

| Addım | Nəticə |
|---|---|
| Ssenari B açılışı | OK — 3 tapıntı, 3 «HESAB:» qrup başlığı |
| Hesab filtri (`dev-kamran`) | OK — «1 / 3 tapıntı göstərilir», yalnız uyğun kart |
| Filtri təmizlə | OK — 3 tapıntı geri gəldi |
| Ssenari J (LAMBDA-ENV-SECRETS) + Fix | OK — «Manual remediation» badge, 5 → 5, «Qalan tapıntılar» bölməsi, `cloudpath-guardrail` YOXDUR (uydurma Deny yoxdur), sirr DƏYƏRLƏRİ görünmür (yalnız adlar) |

**Problem:** heç biri.

## Tlaqimerdən əvvəl qalan risklər

- Danışıq tempi ilə tam 3 dəqiqəlik yoxlama edilməyib — yalnız funksional
  walkthrough. Prezentasiya öncəsi bir dəfə səsli/icazəli dry-run tövsiyə olunur.
- Demo viewing üçün `npm run dev` (Vite) işləməlidir; production üçün
  `npm run build` + statik server də mümkündür (bütün asset-lər lokal).
- Brauzerdə zoom 100% tövsiyə olunur — qraf canvas-ı kiçik ekranda sıxılır.
- LIVE rejim (`ALLOW_LIVE=1`) şəbəkə tələb edir; default sönülüdür — demo
  offline təhlükəsizdir.
