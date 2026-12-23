// YAHYA warehouse training — data layer. Loads catalog.json and exposes helpers.
window.WH = (function () {
  const PARTS = [
    { key: "posuda",   name: "Посуда",        chip: "Склад МБП",      short: "Посуда",      sklad: "Склад МБП",      icon: "utensils",   emoji: "🍽" },
    { key: "hoz",      name: "Хоз. товары",   chip: "Склад Прочее",   short: "Хоз.",        sklad: "Склад Прочее",   icon: "spray-can",  emoji: "🧽" },
    { key: "syrye",    name: "Сырьё",         chip: "Склад Сырьё",    short: "Сырьё",       sklad: "Склад Сырьё",    icon: "milk",       emoji: "🥛" },
    { key: "upakovka", name: "Упаковка",      chip: "Склад Упаковка", short: "Упаковка",    sklad: "Склад Упаковка", icon: "package",    emoji: "📦" },
    { key: "oborud",   name: "Оборудование",  chip: "Оборудование",   short: "Оборуд.",     sklad: "Склад МБП",      icon: "wrench",     emoji: "⚙️" },
  ];
  const partOf = (k) => PARTS.find((p) => p.key === k);

  // Регистр 1С, в котором числится позиция (определяет выбор в диалоге
  // «Выбор типа данных» на шаге 6). Проставлен в catalog.json по коду.
  const REG = {
    nom: { key: "nom", label: "Номенклатура" },
    tov: { key: "tov", label: "Товары" },
  };
  const regInfo = (it) => REG[it && it.reg] || null;

  // Receiver -> normalized {key,label}
  function receiver(it) {
    const r = (it.receiver || "").toLowerCase();
    const hasBar = r.includes("бар");
    const hasMag = r.includes("магаз");
    if (hasBar && hasMag) return { key: "oba", label: "Бар + Магазин" };
    if (hasBar) return { key: "bar", label: "Бар" };
    if (hasMag) return { key: "mag", label: "Магазин" };
    // fallback by part
    if (it.part === "syrye" || it.part === "upakovka") return { key: "bar", label: "Бар" };
    return { key: "mag", label: "Магазин" };
  }

  // Фасовки и единицы 1С больше не угадываются по слову в названии (раньше все стаканы
  // считались «рукав = 27», а крышки «рукав = 50» — неверно для 250 мл и бумажных крышек).
  // Единый источник — count-data.js (window.WH_COUNT), его же берёт «Как считать в 1С».
  // packaging(it) отдаёт позицию оттуда: { unit, packs: [{ n, per }], ... } или null.
  function packaging(it) {
    return window.WH_COUNT ? window.WH_COUNT.byCatalog(it) : null;
  }
  // в catalog.json в «unit» местами склеен комментарий («штСливки заказываете…») — берём только единицу
  function cleanUnit(u) {
    const m = String(u || "").trim().match(/^(шт|кг|л|пачка|упак|коробка|м)(?![а-яё])/i);
    return m ? m[1] : (u || "шт");
  }

  function enrich(raw) {
    return raw.map((it) => {
      const rec = receiver(it);
      const pack = packaging(it);
      return {
        ...it,
        title: (it.exact || it.draft || "").trim(),
        rec,
        pack,
        unitLabel: pack ? pack.unit : cleanUnit(it.unit),
      };
    });
  }

  async function load() {
    const res = await fetch("catalog.json");
    const raw = await res.json();
    return enrich(raw);
  }

  function groupBySection(items) {
    const map = new Map();
    for (const it of items) {
      const s = it.section || "Все";
      if (!map.has(s)) map.set(s, []);
      map.get(s).push(it);
    }
    return [...map.entries()];
  }

  return { PARTS, partOf, receiver, packaging, regInfo, load, groupBySection };
})();
