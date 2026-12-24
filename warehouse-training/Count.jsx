// «Как считать в 1С»: калькулятор рукавов, блоков и пачек для документов,
// которые точка пишет сама (перемещение, возврат, списание, контрольная).
// Данные — window.WH_COUNT (count-data.js).
function Count({ wide, onTab, pick, onPicked }) {
  const C = window.WH_COUNT;
  const [doc, setDoc] = React.useState(() => localStorage.getItem("wh_count_doc") || "inv");
  const [q, setQ] = React.useState("");
  const [who, setWho] = React.useState("all");
  const [sel, setSel] = React.useState(null);
  const isDesktop = window.useIsDesktop();

  React.useEffect(() => { localStorage.setItem("wh_count_doc", doc); }, [doc]);
  // открыть калькулятор сразу, если пришли из карточки товара
  React.useEffect(() => {
    if (pick) { const it = C.byCatalog(pick); if (it) setSel(it); if (onPicked) onPicked(); }
  }, [pick]);

  const d = C.DOCS.find((x) => x.key === doc) || C.DOCS[0];
  const list = C.search(q).filter((it) => who === "all" || it.who === who || it.who === "все");
  const groups = ["Упаковка", "Прочее", "Сырьё"].map((wh) => [wh, list.filter((it) => it.wh === wh)]).filter((g) => g[1].length);
  const box = wide ? { maxWidth: 760, margin: "0 auto", width: "100%", boxSizing: "border-box" } : null;

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%" }}>
      <TopBar title="Как считать в 1С" subtitle="Рукава, блоки и пачки → число для 1С" onBack={() => onTab("home")} />
      <div className="scroll">
        <div className="fade-in" style={box}>
          {/* hero */}
          <div style={{ padding: "20px 20px 6px" }}>
            <div className="eyebrow" style={{ marginBottom: 8 }}>Сам пишешь документ?</div>
            <h1 className="h-screen" style={{ fontSize: wide ? 28 : 23, lineHeight: 1.15 }}>Пиши так, как считает 1С</h1>
            <p style={{ color: "var(--cream-dim)", fontSize: 14.5, lineHeight: 1.5, margin: "10px 0 0" }}>
              Стаканы и крышки — в штуках, молоко и сливки — в килограммах. Выбери документ и позицию: калькулятор скажет, какое число писать.
            </p>
          </div>

          {/* doc selector */}
          <div style={{ padding: "12px 0 0" }}>
            <div className="eyebrow" style={{ margin: "0 20px 10px", color: "var(--cream-mute)" }}>Какой документ</div>
            <div style={{ display: "flex", gap: 8, overflowX: "auto", padding: "0 20px 4px", flexWrap: wide ? "wrap" : "nowrap" }}>
              {C.DOCS.map((x) => <Chip key={x.key} active={x.key === doc} icon={x.icon} onClick={() => setDoc(x.key)}>{x.short}</Chip>)}
            </div>
            <div style={{ margin: "12px 20px 0", display: "flex", gap: 11, borderRadius: 14, padding: "13px 14px",
              background: d.free ? "rgba(159,192,106,0.12)" : "rgba(224,138,106,0.12)",
              border: "1px solid " + (d.free ? "rgba(159,192,106,0.36)" : "rgba(224,138,106,0.36)") }}>
              <Icon name={d.free ? "check-circle" : "alert-triangle"} size={20} color={d.free ? "var(--ok)" : "var(--add)"} style={{ marginTop: 1 }} />
              <div>
                <div style={{ fontSize: 14.5, fontWeight: 700, color: "var(--cream)" }}>{d.title}</div>
                <div style={{ fontSize: 13.5, color: "var(--cream-dim)", lineHeight: 1.45, marginTop: 3 }}>{d.text}</div>
              </div>
            </div>
          </div>

          {/* search + filter */}
          <div style={{ padding: "18px 20px 0" }}>
            <form autoComplete="off" onSubmit={(e) => e.preventDefault()} role="search" style={{ display: "flex", alignItems: "center", gap: 10, background: "var(--choc-800)",
              border: "1px solid var(--line-strong)", borderRadius: 14, padding: "12px 14px" }}>
              <Icon name="search" size={19} color="var(--gold)" />
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Например: стаканчик, молоко, салфетки"
                name="wh-count-q" autoComplete="off" aria-label="Поиск позиции"
                style={{ flex: 1, minWidth: 0, background: "none", border: "none", outline: "none", color: "var(--cream)", fontFamily: "var(--font-sans)", fontSize: 16 }} />
              {q && <button type="button" onClick={() => setQ("")} aria-label="Очистить" style={{ background: "none", border: "none", color: "var(--cream-mute)", cursor: "pointer", display: "inline-flex" }}><Icon name="x" size={18} /></button>}
            </form>
            <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
              <Chip active={who === "all"} onClick={() => setWho("all")}>Все</Chip>
              <Chip active={who === "бар"} icon="coffee" onClick={() => setWho("бар")}>Бар</Chip>
              <Chip active={who === "магазин"} icon="store" onClick={() => setWho("магазин")}>Магазин</Chip>
            </div>
          </div>

          {/* list */}
          <div style={{ padding: "8px 16px 0" }}>
            {groups.length === 0 && (
              <div style={{ textAlign: "center", padding: "36px 20px", color: "var(--cream-mute)", fontSize: 14 }}>
                Ничего не нашли. Попробуй другое слово — «стакан», «молоко», «перчатки».
              </div>
            )}
            {groups.map(([wh, arr]) => (
              <div key={wh} style={{ marginTop: 14 }}>
                <div className="eyebrow" style={{ margin: "0 4px 9px" }}>Склад {wh} · {arr.length}</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {arr.map((it) => <CountRow key={it.name} it={it} onOpen={() => setSel(it)} />)}
                </div>
              </div>
            ))}
          </div>

          {/* how to know the unit */}
          <div className="card" style={{ margin: "22px 20px 0", padding: "13px 14px", display: "flex", gap: 11 }}>
            <Icon name="info" size={19} color="var(--gold)" style={{ marginTop: 1 }} />
            <div style={{ fontSize: 13.5, color: "var(--cream-dim)", lineHeight: 1.45 }}>
              Как понять единицу: в строке документа рядом с количеством стоит <b style={{ color: "var(--cream)" }}>«Ед.»</b> — шт, кг, л или пачка. Пиши число именно в ней.
            </div>
          </div>

          {/* mistakes */}
          <div style={{ padding: "24px 20px 8px" }}>
            <div className="eyebrow" style={{ marginBottom: 10 }}>Так не пишем</div>
            <div style={{ display: "grid", gap: 8, gridTemplateColumns: wide ? "1fr 1fr" : "1fr" }}>
              {C.MISTAKES.map((m, i) => (
                <div key={i} className="card" style={{ padding: "12px 14px" }}>
                  <div style={{ fontSize: 11.5, color: "var(--cream-mute)", letterSpacing: ".06em", textTransform: "uppercase" }}>{m.doc} · {m.item}</div>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 7 }}>
                    <span style={{ fontSize: 18, fontWeight: 800, color: "var(--add)", textDecoration: "line-through" }}>{m.wrong}</span>
                    <Icon name="arrow-right" size={16} color="var(--cream-mute)" />
                    <span style={{ fontSize: 18, fontWeight: 800, color: "var(--ok)" }}>{m.right}</span>
                  </div>
                  <div style={{ fontSize: 12.5, color: "var(--cream-dim)", marginTop: 4 }}>{m.why}</div>
                </div>
              ))}
            </div>
            <div style={{ fontSize: 12, color: "var(--cream-mute)", lineHeight: 1.5, marginTop: 14 }}>
              Фасовки взяты из отгрузок склада Ибраимова за 2026 год. Если на складе поменялась фасовка — скажи управляющей, мы обновим.
            </div>
          </div>
          <div style={{ height: 12 }} />
        </div>
      </div>
      {sel && <CountSheet it={sel} doc={d} desktop={isDesktop} onClose={() => setSel(null)} />}
    </div>
  );
}

function CountThumb({ it, size, eager }) {
  const icon = it.wh === "Сырьё" ? "milk" : it.wh === "Упаковка" ? "package" : "spray-can";
  if (it.img) return <img src={"./assets/warehouse/" + it.img} alt="" loading={eager ? "eager" : "lazy"} style={{ width: size, height: size, objectFit: "cover", borderRadius: 11, background: "#fff", flex: "0 0 auto" }} />;
  return <span style={{ width: size, height: size, borderRadius: 11, background: "var(--choc-600)", color: "var(--gold)", display: "inline-flex", alignItems: "center", justifyContent: "center", flex: "0 0 auto" }}><Icon name={icon} size={Math.round(size * 0.45)} /></span>;
}

function CountRow({ it, onOpen }) {
  const C = window.WH_COUNT;
  return (
    <button onClick={onOpen} className="row-tap card" style={{ display: "flex", alignItems: "center", gap: 12, padding: 9, textAlign: "left", width: "100%" }}>
      <CountThumb it={it} size={52} />
      <span style={{ flex: 1, minWidth: 0 }}>
        <span style={{ display: "block", fontSize: 14.5, fontWeight: 700, color: "var(--cream)", lineHeight: 1.3 }}>{it.title}</span>
        <span style={{ display: "block", fontSize: 12.5, color: "var(--gold)", marginTop: 3 }}>{C.rule(it)}</span>
      </span>
      <span className="badge oba" style={{ flex: "0 0 auto" }}>{C.UNITS[it.unit].short}</span>
      <Icon name="calculator" size={18} color="var(--cream-mute)" />
    </button>
  );
}

// ---- калькулятор позиции ----
function CountSheet({ it, doc, desktop, onClose }) {
  const C = window.WH_COUNT;
  const U = C.UNITS[it.unit];
  const packs = it.packs || [];
  const [cnt, setCnt] = React.useState(() => packs.map(() => 0));
  const [loose, setLoose] = React.useState("");
  const [frac, setFrac] = React.useState(0);
  const [grams, setGrams] = React.useState("");
  const [show, setShow] = React.useState(false);
  const [copied, setCopied] = React.useState("");
  const [copyFail, setCopyFail] = React.useState("");
  const [allV, setAllV] = React.useState(false);
  React.useEffect(() => { const t = setTimeout(() => setShow(true), 10); return () => clearTimeout(t); }, []);
  const close = () => { setShow(false); setTimeout(onClose, 220); };

  const num = (s) => { const v = parseFloat(String(s).replace(",", ".")); return isNaN(v) || v < 0 ? 0 : v; };
  const openBase = packs.length ? packs[0].per : 1;
  const total = packs.reduce((s, p, i) => s + cnt[i] * p.per, 0) + num(loose) + (it.open === "frac" ? frac * openBase : 0) + (it.open === "grams" ? num(grams) / 1000 : 0);
  const empty = total === 0;
  const looseWord = it.looseWord || (it.unit === "шт" ? ["штука", "штуки", "штук"] : it.unit === "пачка" ? ["пачка", "пачки", "пачек"] : it.unit === "упак" ? ["упаковка", "упаковки", "упаковок"] : null);
  const showLoose = it.loose && looseWord;

  // как это записать в заявке на склад (упаковками): только если введены целые упаковки одного вида
  const usedPacks = cnt.map((c, i) => [c, i]).filter(([c]) => c > 0);
  const reqHint = doc.free && usedPacks.length === 1 && !num(loose) && !frac && !num(grams)
    ? { q: usedPacks[0][0], w: C.plural(usedPacks[0][0], packs[usedPacks[0][1]].n) } : null;

  // ✓ — только если правда скопировалось; иначе просим выделить вручную
  const copy = (text, key) => {
    window.WH_copyText(text).then((ok) => {
      if (ok) { setCopyFail(""); setCopied(key); setTimeout(() => setCopied(""), 1500); }
      else { setCopied(""); setCopyFail(key); setTimeout(() => setCopyFail(""), 3500); }
    });
  };
  const failNote = { fontSize: 12.5, fontWeight: 600, color: "var(--warn)", marginTop: 6, lineHeight: 1.4 };
  const step = (i, d) => setCnt((a) => a.map((v, j) => (j === i ? Math.max(0, v + d) : v)));

  const panel = desktop
    ? { position: "absolute", left: "50%", top: "50%", width: "min(500px, 94%)", maxHeight: "90%", background: "var(--choc-800)", borderRadius: 24,
        transform: show ? "translate(-50%, -50%)" : "translate(-50%, -47%)", opacity: show ? 1 : 0, transition: "transform .24s var(--ease-out), opacity .2s ease",
        display: "flex", flexDirection: "column", boxShadow: "0 26px 70px rgba(0,0,0,0.55)" }
    : { position: "absolute", left: 0, right: 0, bottom: 0, maxHeight: "94%", background: "var(--choc-800)", borderTopLeftRadius: 26, borderTopRightRadius: 26,
        transform: show ? "translateY(0)" : "translateY(100%)", transition: "transform .24s var(--ease-out)", display: "flex", flexDirection: "column", boxShadow: "0 -16px 50px rgba(0,0,0,0.5)" };

  const label = { fontSize: 11, color: "var(--cream-mute)", letterSpacing: ".1em", textTransform: "uppercase", marginBottom: 7 };

  return (
    <div style={{ position: "fixed", inset: 0, zIndex: 60 }} role="dialog" aria-modal="true" aria-label={"Калькулятор: " + it.title}>
      <div onClick={close} style={{ position: "absolute", inset: 0, background: "rgba(15,8,3,0.6)", opacity: show ? 1 : 0, transition: "opacity .22s ease" }} />
      <div style={panel}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "center", padding: "10px 0 4px", position: "relative" }}>
          {!desktop && <span style={{ width: 40, height: 4, borderRadius: 999, background: "var(--line-strong)" }} />}
          <button onClick={close} aria-label="Закрыть" style={{ position: "absolute", right: 14, top: 8, width: 34, height: 34, borderRadius: 10, background: "var(--choc-600)",
            border: "none", color: "var(--cream)", cursor: "pointer", display: "inline-flex", alignItems: "center", justifyContent: "center" }}><Icon name="x" size={18} /></button>
        </div>

        <div className="scroll" style={{ padding: "6px 18px 22px" }}>
          <div style={{ display: "flex", gap: 13, alignItems: "center", paddingRight: 30 }}>
            <CountThumb it={it} size={64} eager />
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 17, fontWeight: 800, color: "var(--cream)", lineHeight: 1.25 }}>{it.title}</div>
              <div style={{ fontSize: 12.5, color: "var(--cream-mute)", marginTop: 4 }}>Склад {it.wh}</div>
            </div>
          </div>

          {/* name in 1C */}
          {it.anyFlavour && it.variants ? null : (
          <div style={{ marginTop: 14, background: "var(--choc-700)", border: "1px solid var(--line-strong)", borderRadius: 14, padding: "11px 13px", display: "flex", alignItems: "center", gap: 10 }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 10.5, color: "var(--cream-mute)", letterSpacing: ".1em", textTransform: "uppercase" }}>Название в 1С</div>
              <div style={{ fontSize: 14, fontWeight: 700, color: "var(--cream)", marginTop: 3, lineHeight: 1.35 }}>{it.name}</div>
              {copyFail === "name" && <div style={failNote} role="status">Не скопировалось — выдели вручную</div>}
            </div>
            {(
              <button onClick={() => copy(it.name, "name")} aria-label="Скопировать название" style={{ flex: "0 0 auto", width: 40, height: 40, borderRadius: 11, border: "none", cursor: "pointer",
                background: copied === "name" ? "rgba(159,192,106,0.18)" : copyFail === "name" ? "rgba(224,177,90,0.18)" : "var(--gold)", color: copied === "name" ? "var(--ok)" : copyFail === "name" ? "var(--warn)" : "var(--choc-900)", display: "inline-flex", alignItems: "center", justifyContent: "center" }}>
                <Icon name={copied === "name" ? "check" : copyFail === "name" ? "x" : "copy"} size={18} />
              </button>
            )}
          </div>
          )}

          {/* unit */}
          <div style={{ marginTop: 10, display: "flex", gap: 10, alignItems: "flex-start", background: "rgba(210,168,98,0.1)", border: "1px solid rgba(210,168,98,0.28)", borderRadius: 13, padding: "11px 13px" }}>
            <span className="badge bar" style={{ flex: "0 0 auto", marginTop: 1 }}>{U.short}</span>
            <span style={{ fontSize: 13.5, color: "var(--cream-dim)", lineHeight: 1.45 }}>
              <b style={{ color: "var(--cream)" }}>В 1С {U.word}.</b> {it.note || U.what}
            </span>
          </div>

          {/* inputs */}
          <div style={{ marginTop: 18 }}>
            <div style={label}>Что у тебя в руках</div>
            <div style={{ display: "grid", gap: 9 }}>
              {packs.map((p, i) => (
                <Stepper key={i} title={cap(p.n[2])} sub={"1 " + p.n[0] + " = " + C.fmt(p.per) + " " + U.short + (p.hint ? " (" + p.hint + ")" : "")}
                  value={cnt[i]} onMinus={() => step(i, -1)} onPlus={() => step(i, 1)}
                  onSet={(v) => setCnt((a) => a.map((x, j) => (j === i ? Math.max(0, Math.floor(num(v))) : x)))} />
              ))}
              {showLoose && (
                <NumField title={packs.length ? "И ещё поштучно" : cap(looseWord[2])}
                  sub={packs.length ? looseWord[2] + " отдельно" : !it.looseWord && it.unit !== "шт" ? "открытую тоже считаем за 1" : it.looseWord ? "1 " + looseWord[0] + " = 1 " + U.short : "считаем каждую"}
                  value={loose} onChange={setLoose} />
              )}
              {it.open === "frac" && (
                <div className="card" style={{ padding: "12px 13px" }}>
                  <div style={{ fontSize: 14, fontWeight: 700, color: "var(--cream)" }}>Открытая {packs.length ? packs[0].n[0] : "упаковка"}</div>
                  <div style={{ fontSize: 12.5, color: "var(--cream-mute)", marginTop: 2 }}>Сколько осталось на глаз</div>
                  <div style={{ display: "flex", gap: 7, marginTop: 10, flexWrap: "wrap" }}>
                    {[[0, "нет"], [0.25, "¼"], [0.5, "½"], [0.75, "¾"]].map(([v, t]) => (
                      <Chip key={t} active={frac === v} onClick={() => setFrac(v)}>{t}</Chip>
                    ))}
                  </div>
                </div>
              )}
              {it.open === "grams" && (
                <NumField title={packs.length ? "Открытая пачка, взвесил" : "Взвесил"} sub="граммов на весах (без упаковки)" value={grams} onChange={setGrams} suffix="г" />
              )}
            </div>
          </div>

          {/* result */}
          <div style={{ marginTop: 16, borderRadius: 16, padding: "15px 16px", background: empty ? "var(--choc-700)" : "linear-gradient(105deg, #d2a862, #b98e48)",
            border: empty ? "1px dashed var(--line-strong)" : "none", display: "flex", alignItems: "center", gap: 12 }} aria-live="polite">
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 11, letterSpacing: ".12em", textTransform: "uppercase", fontWeight: 700, color: empty ? "var(--cream-mute)" : "rgba(34,20,9,0.7)" }}>
                {doc.free ? "Это " + U.short + " в 1С" : "Пиши в «Количество»"}
              </div>
              <div style={{ fontSize: 32, fontWeight: 800, lineHeight: 1.1, marginTop: 3, color: empty ? "var(--cream-mute)" : "var(--choc-900)" }}>
                {C.fmt(total)} <span style={{ fontSize: 16, fontWeight: 700 }}>{U.short}</span>
              </div>
            </div>
            {!empty && (
              <button onClick={() => copy(C.fmt(total), "num")} aria-label="Скопировать число" style={{ flex: "0 0 auto", width: 44, height: 44, borderRadius: 12, border: "none", cursor: "pointer",
                background: "rgba(34,20,9,0.16)", color: "var(--choc-900)", display: "inline-flex", alignItems: "center", justifyContent: "center" }}>
                <Icon name={copied === "num" ? "check" : copyFail === "num" ? "x" : "copy"} size={20} />
              </button>
            )}
          </div>
          {!empty && copyFail === "num" && <div style={failNote} role="status">Не скопировалось — выдели вручную</div>}
          {empty && <div style={{ fontSize: 12.5, color: "var(--cream-mute)", marginTop: 8 }}>Нажми «+» или впиши число — сразу увидишь ответ.</div>}

          {doc.free && packs.length > 0 && (
            <div style={{ marginTop: 10, display: "flex", gap: 10, background: "rgba(159,192,106,0.12)", border: "1px solid rgba(159,192,106,0.32)", borderRadius: 13, padding: "11px 13px" }}>
              <Icon name="send" size={17} color="var(--ok)" style={{ marginTop: 1 }} />
              <span style={{ fontSize: 13, color: "var(--cream-dim)", lineHeight: 1.45 }}>
                {reqHint
                  ? <span>В заявке на склад можно так: «Количество» <b style={{ color: "var(--cream)" }}>{reqHint.q}</b>, «Комментарий» <b style={{ color: "var(--cream)" }}>«{reqHint.w}»</b>. Эмиль переведёт.</span>
                  : <span>В заявке на склад можно писать упаковками: число в «Количество», слово («рукава», «блока») в «Комментарий». Эмиль переведёт.</span>}
              </span>
            </div>
          )}

          {/* названия вкусов: после калькулятора, свёрнуто */}
          {it.anyFlavour && it.variants && (
            <div style={{ marginTop: 18 }}>
              <div style={label}>Каждый вкус — своя строка в 1С</div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 7 }}>
                {(allV ? it.variants : it.variants.slice(0, 8)).map((v) => (
                  <button key={v} onClick={() => copy(v, v)} style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer",
                    padding: "8px 11px", borderRadius: 10, fontFamily: "var(--font-sans)", fontSize: 12.5, fontWeight: 600, textAlign: "left",
                    border: "1px solid " + (copied === v ? "rgba(159,192,106,0.5)" : "var(--line-strong)"),
                    background: copied === v ? "rgba(159,192,106,0.16)" : "var(--choc-700)", color: copied === v ? "var(--ok)" : "var(--cream)" }}>
                    <Icon name={copied === v ? "check" : copyFail === v ? "x" : "copy"} size={13} />{v}
                  </button>
                ))}
              </div>
              {copyFail && it.variants.includes(copyFail) && <div style={failNote} role="status">Не скопировалось — выдели вручную: <span style={{ color: "var(--cream)" }}>{copyFail}</span></div>}
              {it.variants.length > 8 && !allV && (
                <button onClick={() => setAllV(true)} style={{ marginTop: 8, background: "none", border: "none", color: "var(--gold)", cursor: "pointer",
                  fontFamily: "var(--font-sans)", fontSize: 13, fontWeight: 700, padding: "4px 0" }}>Показать все {it.variants.length}</button>
              )}
              <div style={{ fontSize: 12, color: "var(--cream-mute)", marginTop: 7 }}>Нажми на название — оно скопируется. Остаток каждого вкуса — своей строкой.</div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function Stepper({ title, sub, value, onMinus, onPlus, onSet }) {
  const btn = { width: 44, height: 44, borderRadius: 12, border: "1px solid var(--line-strong)", background: "var(--choc-600)", color: "var(--cream)",
    cursor: "pointer", display: "inline-flex", alignItems: "center", justifyContent: "center", flex: "0 0 auto" };
  return (
    <div className="card" style={{ padding: "10px 11px 10px 13px", display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 14, fontWeight: 700, color: "var(--cream)" }}>{title}</div>
        <div style={{ fontSize: 12.5, color: "var(--gold)", marginTop: 2 }}>{sub}</div>
      </div>
      <button onClick={onMinus} aria-label={"Меньше: " + title} style={btn}><Icon name="minus" size={18} /></button>
      <input value={value} onChange={(e) => onSet(e.target.value)} inputMode="numeric" aria-label={title} autoComplete="off"
        style={{ width: 52, height: 44, textAlign: "center", borderRadius: 12, border: "1px solid var(--line-strong)", background: "var(--choc-800)",
          color: "var(--cream)", fontSize: 18, fontWeight: 800, fontFamily: "var(--font-sans)", outline: "none" }} />
      <button onClick={onPlus} aria-label={"Больше: " + title} style={{ ...btn, background: "var(--gold)", color: "var(--choc-900)", border: "none" }}><Icon name="plus" size={18} /></button>
    </div>
  );
}

function NumField({ title, sub, value, onChange, suffix }) {
  return (
    <div className="card" style={{ padding: "10px 11px 10px 13px", display: "flex", alignItems: "center", gap: 10 }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 14, fontWeight: 700, color: "var(--cream)" }}>{title}</div>
        <div style={{ fontSize: 12.5, color: "var(--cream-mute)", marginTop: 2 }}>{sub}</div>
      </div>
      <input value={value} onChange={(e) => onChange(e.target.value.replace(/[^0-9.,]/g, ""))} inputMode="decimal" placeholder="0" aria-label={title} autoComplete="off"
        style={{ width: 92, height: 44, textAlign: "center", borderRadius: 12, border: "1px solid var(--line-strong)", background: "var(--choc-800)",
          color: "var(--cream)", fontSize: 18, fontWeight: 800, fontFamily: "var(--font-sans)", outline: "none" }} />
      {suffix && <span style={{ fontSize: 14, color: "var(--cream-mute)", fontWeight: 700 }}>{suffix}</span>}
    </div>
  );
}

window.Count = Count;
