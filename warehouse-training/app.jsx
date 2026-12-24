// App orchestrator: loads catalog, routes screens, holds the product sheet.
//
// История браузера (кнопка «Назад» телефона): каждый экран и каждая открытая карточка —
// своя запись history.pushState({ wh: { tab, sheet, csel, i } }). «Назад» сначала закрывает
// карточку товара или калькулятор, потом возвращает на предыдущий экран приложения и только
// потом уходит из раздела (в вики — на предыдущую страницу). Работает и в iframe вики,
// и если открыть приложение отдельно.
//   tab   — экран: home | guide | catalog | search | count
//   sheet — открытая карточка товара (ключ part:n из catalog.json) или null
//   csel  — открытый калькулятор «Как считать в 1С» (name из count-data.js) или null
//   i     — номер записи от входа в приложение (0 — первая)
const WH_itemKey = (it) => (it ? it.part + ":" + it.n : null);

function App() {
  const [items, setItems] = React.useState(null);
  const [nav, setNav] = React.useState(() => {
    const h = window.history.state && window.history.state.wh;
    if (h && h.tab) return { tab: h.tab, sheet: null, csel: null };
    const t = localStorage.getItem("wh_tab");
    return { tab: t && t !== "quiz" ? t : "home", sheet: null, csel: null };
  });
  const tab = nav.tab;
  const [part, setPart] = React.useState("posuda");
  const isDesktop = window.useIsDesktop();
  // зеркало наших записей истории: stack[i] — состояние записи i, depth — текущая запись
  const depth = React.useRef(0);
  const stack = React.useRef([]);

  React.useEffect(() => { window.WH.load().then(setItems).catch((e) => { console.error(e); setItems([]); }); }, []);
  React.useEffect(() => { localStorage.setItem("wh_tab", tab); }, [tab]);

  React.useEffect(() => {
    const h = window.history.state && window.history.state.wh;
    depth.current = h && typeof h.i === "number" ? h.i : 0;
    const st = { tab: nav.tab, sheet: null, csel: null, i: depth.current };
    stack.current[depth.current] = st;
    try { window.history.replaceState(Object.assign({}, window.history.state, { wh: st }), ""); } catch (e) {}
    const onPop = (e) => {
      const s = e.state && e.state.wh;
      if (!s) { setNav((n) => ({ tab: n.tab, sheet: null, csel: null })); return; }
      depth.current = typeof s.i === "number" ? s.i : 0;
      stack.current[depth.current] = s;
      setNav({ tab: s.tab || "home", sheet: s.sheet || null, csel: s.csel || null });
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  // новая запись истории (или замена текущей) — и показать её
  const go = (next, replace) => {
    const i = replace ? depth.current : depth.current + 1;
    const st = { tab: next.tab, sheet: next.sheet || null, csel: next.csel || null, i };
    try {
      if (replace) window.history.replaceState(Object.assign({}, window.history.state, { wh: st }), "");
      else window.history.pushState({ wh: st }, "");
    } catch (e) {}
    depth.current = i;
    stack.current[i] = st;
    stack.current.length = i + 1;
    setNav({ tab: st.tab, sheet: st.sheet, csel: st.csel });
  };
  const cur = () => (window.history.state && window.history.state.wh) || null;

  const goTab = (t) => {
    if (nav.sheet || nav.csel) { go({ tab: t }); return; }
    if (t === nav.tab) return;
    // тот же экран, что на шаг раньше (стрелка в шапке → Главная) — шаг назад по истории, а не новая запись
    const prev = stack.current[depth.current - 1];
    if (prev && prev.tab === t && !prev.sheet && !prev.csel) { window.history.back(); return; }
    go({ tab: t });
  };
  const openPart = (p) => { setPart(p); go({ tab: "catalog" }); };
  const openSheet = (it) => { if (it) go({ tab: nav.tab, sheet: WH_itemKey(it) }); };
  const closeSheet = () => {
    const c = cur();
    if (c && c.sheet) window.history.back();
    else setNav((n) => ({ tab: n.tab, sheet: null, csel: n.csel }));
  };
  // из карточки товара — сразу в калькулятор «Как считать в 1С» для этой позиции:
  // запись карточки заменяется экраном «Считать», поверх — запись калькулятора
  const openCount = (it) => {
    const c = window.WH_COUNT && window.WH_COUNT.byCatalog(it);
    go({ tab: "count" }, true);
    if (c) go({ tab: "count", csel: c.name });
  };
  const openCalc = (c) => { if (c) go({ tab: "count", csel: c.name }); };
  const closeCalc = () => {
    const c = cur();
    if (c && c.csel) window.history.back();
    else setNav((n) => ({ tab: n.tab, sheet: n.sheet, csel: null }));
  };

  const sheet = nav.sheet && items ? items.find((x) => WH_itemKey(x) === nav.sheet) || null : null;
  const calc = nav.csel && window.WH_COUNT ? window.WH_COUNT.items.find((x) => x.name === nav.csel) || null : null;
  const countEl = (wide) => <Count wide={wide} onTab={goTab} sel={calc} onSel={openCalc} onClose={closeCalc} />;

  if (!items) {
    return (
      <div style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 16, color: "var(--cream-mute)" }}>
        <img src="./assets/logos/yahya-logo-gold.png" alt="YAHYA" style={{ height: 30, opacity: 0.9 }} />
        <div style={{ width: 26, height: 26, border: "3px solid var(--choc-600)", borderTopColor: "var(--gold)", borderRadius: 999, animation: "spin 0.8s linear infinite" }} />
        <style>{"@keyframes spin{to{transform:rotate(360deg)}}"}</style>
      </div>
    );
  }

  const showNav = tab === "home" || tab === "catalog" || tab === "search" || tab === "count";

  if (isDesktop) {
    return (
      <div style={{ height: "100%", display: "flex", minHeight: 0, position: "relative" }}>
        <Sidebar tab={tab} onTab={goTab} />
        <main style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", minHeight: 0 }}>
          {tab === "home" && (
            <div className="scroll">
              <Home items={items} wide onTab={goTab} onPart={openPart} onSearch={() => goTab("search")} />
            </div>
          )}
          {tab === "guide" && <Guide wide onTab={goTab} onPart={openPart} />}
          {tab === "catalog" && <Catalog items={items} wide initialPart={part} onOpen={openSheet} onTab={goTab} />}
          {tab === "search" && <Search items={items} wide onOpen={openSheet} onTab={goTab} />}
          {tab === "count" && countEl(true)}
        </main>
        {sheet && <ProductSheet key={nav.sheet} it={sheet} desktop onClose={closeSheet} onCount={openCount} />}
      </div>
    );
  }

  return (
    <div style={{ height: "100%", display: "flex", flexDirection: "column", position: "relative", minHeight: 0 }}>
      {tab === "home" && (
        <div className="scroll">
          <Home items={items} onTab={goTab} onPart={openPart} onSearch={() => goTab("search")} />
        </div>
      )}
      {tab === "guide" && <Guide onTab={goTab} onPart={openPart} />}
      {tab === "catalog" && <Catalog items={items} initialPart={part} onOpen={openSheet} onTab={goTab} />}
      {tab === "search" && <Search items={items} onOpen={openSheet} onTab={goTab} />}
      {tab === "count" && countEl(false)}

      {showNav && <BottomNav tab={tab} onTab={goTab} />}
      {sheet && <ProductSheet key={nav.sheet} it={sheet} onClose={closeSheet} onCount={openCount} />}
    </div>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(<App />);
