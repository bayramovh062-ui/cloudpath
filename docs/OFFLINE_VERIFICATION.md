# CloudPath — Offline əməliyyat yoxlaması

**Tarix:** 14 dekabr 2026 · **Mühit:** Windows, repo `cloudpath/`,
backend `uvicorn api:app --port 8000`, frontend `npm run dev` :5173
(və `npm run build` → `dist/`).

## Metod

Real "internet-i söndürmə" simulyasiyası bu mühitdə təhlükəsiz aparıla bilmədi
(verilən maşının şəbəkəsini tam bloklamaq istifadəçinin digər işlərini də
dayandırardı). Əvəzinə tətbiqin **bütün şəbəkə sorğuları enumerasiya** edildi:

1. `frontend/dist` build-ində və `index.html`-də xarici URL axtarışı
   (`googleapis`, `gstatic`, `cdn`, `http` istisna `localhost`).
2. Brauzerdə `performance.getEntriesByType('resource')` ilə real səhifə
   yüklənməsində xarici sorğuların siyahısı.
3. `document.fonts` ilə şrift statusları, `getComputedStyle` ilə ikon
   fontunun tətbiqi.
4. Bütün API çağırışlarının `http://localhost:8000`-ə getdiyinin yoxlanması
   (`frontend/src/api.js` — `API = VITE_API_URL || http://localhost:8000`).

## Tapılan xarici asılılıq və həll

Phase H-dən əvvəl `index.html` Google Fonts CDN-ə (`fonts.googleapis.com`,
`fonts.gstatic.com`) bağlanırdı: Inter, Source Code Pro və Material Symbols
(oradan yüklənirdi → **offline-da şriftlər və ikonlar sınardı**).

Həll: bütün şriftlər lokal vendor edildi — `frontend/public/fonts/`:

| Fayl | Məzmum |
|---|---|
| `inter-latin.woff2` + `inter-latin-ext.woff2` | Inter variable (50/85 KB) — Azərbaycan hərfləri (ə, ğ, ş, İ, ı) latin-ext-dədir, hər iki subset saxlanılıb |
| `scp-latin.woff2` + `scp-latin-ext.woff2` | Source Code Pro variable |
| `material-symbols-outlined.woff2` | Material Symbols Outlined variable (~1.1 MB) |
| `fonts-local.css` | `@font-face` + `.material-symbols-outlined` qaydaları |

`index.html` artıq yalnız `/fonts/fonts-local.css` yükləyir; CDN linkləri
silinib. Cəmi ~1.3 MB lokal asset.

## Yoxlama nəticələri

| Yoxlama | Nəticə |
|---|---|
| `npm run build` | Uğurlu (yalnız >500 kB chunk xəbərdarlığı, funksional deyil) |
| `dist/` xarici URL | **Heç biri** — `index.html` və CSS-də yalnız `/fonts/*` |
| Səhifə resurs sorğuları | `external: []` — sıfır xarici request |
| `document.fonts` | Inter: loaded, Material Symbols Outlined: **loaded** |
| İkon fontu | `getComputedStyle` → `"Material Symbols Outlined"` |
| Azərbaycan hərfləri | latin + latin-ext subsetləri ilə tam əhatə |
| Backend əlaqəsi | Bütün API çağırışları `localhost:8000`; `/analyze`, `/verify`, `/samples`, `/results`, `/report`, `/qr/*` lokal |
| Nümunə ssenarilər | `/samples` backend-dən, tam lokal |
| QR-Guard | Default **offline** (`ALLOW_LIVE` sönülü); `live=true` şəbəkə tələb edir — bu, tək şübhəli rejimdir və defaultda bağlıdır |

## Yekun

- **Frontend asset-ləri:** tam offline — şrift, ikon, CSS, JS hamısı lokal.
- **Backend:** yalnız `localhost` — şəbəkə tələb etmir.
- **Tək xarici şəbəkə imkanı:** QR-Guard `live=true` rejimi (opt-in,
  `ALLOW_LIVE=1` tələb edir) və Vite dev server-in özünün HTTPS sorğuları
  (dev-mode source-map/metadata — production `dist/` üçün irrelevant).
- **Qeyd:** fiziki NIC-bloklama testi aparılmayıb; nəticə built asset-lərin
  xarici URL-suz olması + runtime resource enumeration-a əsaslanır. Hər iki
  sübut birlikdə «frontend tam offline işləyir» nəticəsini dəstəkləyir.
