// Official KSIs: what this scan can show for FedRAMP's published list.
// Evidence only. Infrastructure code cannot prove most KSIs, so nothing here says "met".
(() => {
  const { el } = Dash;

  function evidenceLabel(indicator) {
    const found = indicator.controls_found.length;
    if (!indicator.controls.length) return "No controls mapped";
    if (!found) return "No evidence in this scan";
    return `${found} of ${indicator.controls.length} mapped controls seen`;
  }

  const row = (indicator) => {
    const missing = indicator.controls.filter((c) => !indicator.controls_found.includes(c));
    return el("details", { class: "official" },
      el("summary", null,
        el("span", { class: "ksi-id" }, indicator.ksi_id),
        el("span", null, indicator.name),
        el("span", { class: "muted" }, evidenceLabel(indicator))),
      el("div", { class: "official-detail" },
        el("p", null, indicator.statement),
        indicator.optional_for_classes.length
          ? el("p", { class: "muted" },
            `Optional for class ${indicator.optional_for_classes.join(", ").toUpperCase()}.`)
          : null,
        indicator.controls_found.length
          ? el("p", null, "Seen in this scan: ",
            el("code", null, indicator.controls_found.join(", ")))
          : null,
        missing.length
          ? el("p", { class: "muted" }, "Not seen: ", el("code", null, missing.join(", ")))
          : null));
  };

  Dash.view({
    id: "official",
    title: "Official KSIs",
    render(scan) {
      const { official } = scan;
      return el("div", { class: "panel" },
        el("div", { class: "official-intro" },
          el("h2", null,
            `Evidence for ${official.with_evidence} of ${official.total} official FedRAMP KSIs`),
          el("p", { class: "muted" },
            "Evidence is not compliance. Most KSIs cover processes that infrastructure code " +
            "cannot show, so a control seen here is something to give an assessor, " +
            "not proof that the KSI is met."),
          el("p", { class: "muted" }, `FedRAMP Consolidated Rules ${official.version}.`)),
        official.themes.map((theme) => [
          el("h2", { class: "official-theme" }, `${theme.name} (${theme.id})`),
          theme.indicators.map(row),
        ]));
    },
  });
})();
