# CloudPath

QR fişinqdən bulud hesabının ələ keçirilməsinə qədər iki qatlı müdafiə.

**BEU Kiberinnovasiya 2026** müsabiqəsi üçün layihə (fərdi iştirak). İstiqamət: Şəbəkə və Sistem Təhlükəsizliyi.

Layihənin ətraflı izahı (başqa AI və ya yeni iştirakçı üçün): [AI_BRIEF.md](AI_BRIEF.md). Plan: [PLAN.md](PLAN.md).

## Nədir

- **1-ci qat: QR-Guard.** QR koddakı linki səhifəni açmadan yoxlayır (yönləndirmə zənciri, domen yaşı, brend təqlidi) və nəticəni Azərbaycan dilində izah edir. *(qurulub: `POST /qr/check`, `POST /qr/decode`)*
- **2-ci qat: CloudPath.** AWS hesabının IAM icazələrini yalnız oxuma rejimində, ixrac edilmiş JSON ilə analiz edir. Hücumçunun giriş əldə etdikdən sonra Administrator ola biləcəyi icazə zəncirlərini tapır, hücum hekayəsi və hazır düzəliş (Deny siyasəti) yaradır, düzəliş tətbiq edildikdən sonra analizi yenidən işlədib yolun yox olduğunu və risk balının azaldığını göstərir.

## Təhlükəsizlik prinsipləri

- Sistem **offline** işləyir, AWS açarı tələb etmir və heç nəyi dəyişmir.
- Repoda **yalnız sintetik** məlumat var (`fixtures/`). Real hesab ixracını və ya açarları bura qoymayın.
- Linklər yoxlananda səhifə açılmır, JavaScript icra edilmir, daxili IP-lərə sorğu bloklanır.

## Giriş formatı

1. `aws iam get-account-authorization-details > iam.json`
2. İstəyə görə: `aws lambda list-functions`-un `Functions` siyahısı `LambdaFunctions` açarı ilə eyni fayla əlavə olunur (funksiya və rolun əlaqəsi üçün).

## İşə salmaq

```bash
cd backend
pip install -r requirements.txt
python -m cloudpath.analyze ../fixtures/scenario_b_iam_permissions.json --verify
cd ..
pytest
```

API və frontend (iki ayrı terminal):

```bash
cd backend && uvicorn api:app --reload --port 8000
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Status (29 noyabr 2026)

- [x] Repo strukturu, IAM parser, hücum qrafı
- [x] 9 qayda (Lambda kodu dəyişmə, PassRole+Lambda, 7 IAM icazə qaydası)
- [x] Düzəliş generatoru, düzəlişdən sonra yenidən yoxlama, risk balı
- [x] Sintetik ssenarilər A, B, C (20 test keçir)
- [x] FastAPI (`/analyze`, `/verify`, `/samples`), testlər `tests/test_api.py`
- [x] Frontend (Stitch dizaynı əsasında): yükləmə, analiz paneli, hücum təkrarı, düzəliş nəticəsi, nəticələr cədvəli (`GET /results`), QR-Guard səhifəsi. Brauzerdə yoxlanmalıdır
- [x] QR-Guard: link analizi (`POST /qr/check`), QR şəkli oxuma (`POST /qr/decode`, opencv), 40 linklik sintetik test seti, testlər `tests/test_qrguard.py`. Real kamera şəkli və brauzerdə yoxlanmalıdır
- [ ] Real IAM ixracı ilə yoxlama, nəticə cədvəli, sənədlər, demo
