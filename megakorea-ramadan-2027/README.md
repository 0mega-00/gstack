# MegaKorea — دليل رمضان 2027 في كوريا | Ramadan 2027 Korea Hub

الصفحة الرسمية على الويب (صفحة واحدة، بالعربية RTL) لقناة **MegaKorea** عن رمضان 2027 في كوريا.

**Live URL:** https://0mega-00.github.io/gstack/megakorea-ramadan-2027/

## What is on the page

- **Hero** — `MegaKorea | دليل كوريا للمسلمين والعرب` + trust line + YouTube / Telegram / Instagram / TikTok buttons + countdown to 8 Feb 2027.
- **Ramadan 2027 overview** — expected start ≈ 8 February 2027 (to be confirmed by the official moon sighting), Eid al-Fitr ≈ 8–9 March 2027, winter-fasting notes, Seoul day-1 times (06:01 / 18:03).
- **7 cities** — day-1 Suhoor / Iftar table (Seoul, Busan, Daejeon, Daegu, Gwangju, Incheon, Jeju), astronomical calculation (MWL) reference.
- **Halal golden rules** — certified halal / seafood / vegetarian + hidden ingredients (육수, 젤라틴, 미림/맛술, 돼지고기).
- **Videos** — EP160-L, EP182-L, EP164 cards + "upcoming" cards for EP183–EP185 (Ramadan 2027 series).
- **First trip essentials** — Naver Map / KakaoMap, T-money / WOWPASS, KTX / SRT, Tax Refund.
- **Channel promise** — 3 tiers (1,000 / 10,000 / 100,000).
- **FAQ** — 11 questions as an accordion + `FAQPage` JSON-LD.
- **English summary block** — `Ramadan 2027 Korea`, `Seoul Suhoor Iftar time 2027`, `Muslim in Korea Ramadan`, `Halal food Korea Ramadan`.

## SEO package

- `<title>`, `description`, `keywords` (AR + EN), canonical, hreflang (ar / x-default)
- Open Graph + Twitter Card (`assets/og-image.jpg`, 1200×630)
- JSON-LD `@graph`: Organization, WebSite, WebPage, 3 × VideoObject, FAQPage
- `sitemap.xml` (root sitemap: `../sitemap.xml`, `../robots.txt`), `robots.txt`

## Adding EP183–EP185 links after upload

Open `index.html` → section `#videos` → the block marked
`▶ EP183 ~ EP185 (سلسلة رمضان 2027): 업로드 후 링크 교체 위치`.

For each `article.ep-card[data-ep="EPxxx"]`:

1. change `<a class="soon" href="#">` → `<a class="soon" href="https://youtu.be/XXXXXXXXXXX" target="_blank" rel="noopener">`
2. change the label `قريباً` → `شاهد الآن ←`
3. change `class="card ep-card"` → `class="card ep-card live"` (gold button style)

## Files

```
index.html            single-page hub (inline CSS + JSON-LD + countdown JS)
assets/               logo (png/webp), favicon, apple-touch-icon, og-image.jpg, video thumbnails (webp)
robots.txt            sitemap pointer for the folder
sitemap.xml           sitemap of this page
```

## Sources & disclaimers

- Dates: Umm al-Qura calendar 1448H (1 Ramadan = Mon 8 Feb 2027; Eid al-Fitr = 8–9 Mar 2027, ±1 day by moon sighting). Official confirmation is by the moon sighting announcement.
- Times: astronomical calculation (MWL) — reference only, verify with the local mosque.
- Halal section is a checking guide, not a fatwa.
- The page contains no personal information (no age, job, company, address or face).

Last updated: 2026-12-30
