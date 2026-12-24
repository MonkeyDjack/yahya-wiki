# vendor/ — сторонние файлы «Склада ХОЗ»

Лежат здесь, чтобы приложение не ходило на чужой CDN (unpkg.com) и не тянуло всю библиотеку иконок.
Файлы хранятся байт в байт (`.gitattributes`: `warehouse-training/vendor/** -text`) — у тега `<script>` стоит `integrity`.

| Файл | Откуда | sha384 |
|---|---|---|
| `react-18.3.1.production.min.js` | https://unpkg.com/react@18.3.1/umd/react.production.min.js | `DGyLxAyjq0f9SPpVevD6IgztCFlnMF6oW/XQGmfe+IsZ8TqEiDrcHkMLKI6fiB/Z` |
| `react-dom-18.3.1.production.min.js` | https://unpkg.com/react-dom@18.3.1/umd/react-dom.production.min.js | `gTGxhz21lVGYNMcdJOyq01Edg0jhn/c22nsx0kyqP0TxaV5WVdsSH1fSDUf5YJj1` |
| `lucide-icons.js` | собран `make-icons.js` из https://unpkg.com/lucide@1.52.0/dist/umd/lucide.min.js (sha384 `SSRIJfpvnhji4rCcULgpNXRJjQ9P/odU9OaWxSumsZiokvJ7zAu4PGQVWyWxTG3u`) | меняется при пересборке — integrity не ставим |

Лицензии: React — MIT, Lucide — ISC.

## Иконки

`lucide-icons.js` — 38 иконок (около 8 КБ вместо 450 КБ полной библиотеки) с тем же API:
`window.lucide.icons[PascalName]` и `window.lucide.createElement(iconNode)`. Его читает `Icon` в `ui.jsx`.

Если в `*.jsx`, `data.js` или `count-data.js` появилась новая иконка (`<Icon name="…">`, `icon: "…"`),
пересоберите файл (нужен Node.js), из папки `warehouse-training`:

```
curl -sSfL -o lucide.min.js https://unpkg.com/lucide@1.52.0/dist/umd/lucide.min.js
node vendor/make-icons.js lucide.min.js > vendor/lucide-icons.js
rm lucide.min.js
```

и поменяйте `?v=` у `vendor/lucide-icons.js` в `warehouse-training/index.html`.
Забыли — иконка не появится, а в консоли будет предупреждение «Склад ХОЗ: нет иконки …».
