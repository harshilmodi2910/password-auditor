"use strict";

const DEBOUNCE_MS = 150;

const TIERS = {
  broken: { text: "Broken or obsolete for passwords", level: "bad" },
  unsuited: { text: "Wrong tool for storing passwords", level: "middling" },
  acceptable: { text: "Acceptable, check the parameters", level: "good" },
  unknown: { text: "Not recognised", level: "none" },
};

const $ = (id) => document.getElementById(id);

// Theme. Runs straight away, before the body exists, to avoid a flash.

function savedTheme() {
  try {
    const theme = localStorage.getItem("theme");
    return theme === "light" || theme === "dark" ? theme : null;
  } catch {
    return null; // storage can be blocked, the toggle still works without it
  }
}

function currentTheme() {
  return document.documentElement.dataset.theme;
}

document.documentElement.dataset.theme =
  savedTheme() || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");

function setupTheme() {
  const button = $("theme-toggle");
  const other = () => (currentTheme() === "dark" ? "light" : "dark");
  const showLabel = () => {
    button.textContent = other() === "light" ? "Light theme" : "Dark theme";
  };
  showLabel();
  button.addEventListener("click", () => {
    document.documentElement.dataset.theme = other();
    showLabel();
    try {
      localStorage.setItem("theme", currentTheme());
    } catch {
      // not being able to remember it is fine
    }
  });
}

// Small DOM helpers. Text only ever goes in through textContent.

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// Leaves unchanged text alone so screen readers are not told about it again.
function setText(node, value) {
  const text = String(value);
  if (node.textContent !== text) node.textContent = text;
}

function setList(list, items) {
  const now = Array.from(list.children, (li) => li.textContent);
  if (now.length === items.length && now.every((text, i) => text === items[i])) return;
  list.replaceChildren(...items.map((text) => el("li", text)));
}

// Shows one of the three states a panel can be in.
function showState(panel, state, message) {
  for (const name of ["empty", "error", "results"]) {
    $(`${panel}-${name}`).hidden = name !== state;
  }
  setText($(`${panel}-error`), state === "error" ? message : "");
}

// Requests

async function request(path, options) {
  let response;
  try {
    response = await fetch(path, options);
  } catch (err) {
    if (err.name === "AbortError") throw err;
    throw new Error("Could not reach the local server. Check that it is still running.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

function post(path, body, signal) {
  return request(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

// Returns a function to call on every edit. It waits for a pause, and cancels
// whatever was still running so an old answer can't overwrite a newer one.
function makeChecker(panel, path, getBody, render) {
  let timer;
  let controller;
  return () => {
    clearTimeout(timer);
    if (controller) controller.abort();
    const body = getBody();
    if (body === null) {
      showState(panel, "empty");
      return;
    }
    const mine = new AbortController();
    controller = mine;
    timer = setTimeout(async () => {
      try {
        const result = await post(path, body, mine.signal);
        if (mine.signal.aborted) return;
        render(result);
        showState(panel, "results");
      } catch (err) {
        if (!mine.signal.aborted) showState(panel, "error", err.message);
      }
    }, DEBOUNCE_MS);
  };
}

// Password panel

// meta.labels runs from the highest band to the lowest. This turns it round
// and works out where each band ends.
function labelBands(meta) {
  const low = [...meta.labels].reverse();
  return low.map((band, i) => ({
    label: band.label,
    floor: band.floor,
    next: i + 1 < low.length ? low[i + 1].floor : null,
    level: ["bad", "bad", "middling", "good", "good"][i],
  }));
}

function bandEnd(band, meta) {
  return band.next === null ? meta.max_score : band.next;
}

function setupBar(meta) {
  for (const band of labelBands(meta)) {
    const segment = el("div", undefined, "segment");
    segment.style.flex = `${bandEnd(band, meta) - band.floor} 1 0`;
    const track = el("div", undefined, "segment-track");
    track.append(el("div", undefined, "segment-fill"));
    segment.append(track, el("div", band.label));
    $("bar").append(segment);
  }
}

function renderBar(result, meta) {
  const bands = labelBands(meta);
  const level = bands.find((band) => band.label === result.label).level;
  $("score-label").dataset.level = level;
  $("bar").dataset.level = level;
  bands.forEach((band, i) => {
    const part = (result.score - band.floor) / (bandEnd(band, meta) - band.floor);
    const segment = $("bar").children[i];
    segment.dataset.current = String(band.label === result.label);
    const fill = segment.querySelector(".segment-fill");
    fill.style.transform = `scaleX(${Math.min(Math.max(part, 0), 1)})`;
  });
}

function setupEstimates(meta) {
  for (const scenario of meta.scenarios) {
    const row = el("tr");
    row.setAttribute("role", "row");
    const name = el("th", scenario.name);
    name.scope = "row";
    name.setAttribute("role", "rowheader");
    const rate = el("td", scenario.rate, "rate");
    rate.setAttribute("role", "cell");
    const time = el("td", "n/a");
    time.setAttribute("role", "cell");
    time.id = `time-${scenario.key}`;
    row.append(name, rate, time);
    $("estimates").append(row);
  }
  $("estimate-note").textContent = meta.estimate_note;
}

function addRule(list, name, value) {
  const row = el("div");
  row.append(el("dt", name), el("dd", value, "value"));
  list.append(row);
  return row;
}

// The small bar shows how much of the whole score this part is worth.
function addPoints(name, points, maxScore, how) {
  const row = addRule($("points"), name, points);
  const share = el("dd", undefined, "share");
  share.setAttribute("aria-hidden", "true");
  const fill = el("div", undefined, "share-fill");
  fill.style.width = `${(points / maxScore) * 100}%`;
  share.append(fill);
  row.append(share, el("dd", how, "how"));
}

function setupScoring(meta) {
  const { length, variety, patterns, distinct } = meta.points;
  const total = meta.max_score;
  addPoints("Length", length.max, total,
    `Scales up to ${length.full_at} characters, which gets all the points.`);
  addPoints("Variety", variety.max, total,
    `${variety.per_class} for each of lowercase, uppercase, digits and symbols. ` +
    "Non-ASCII characters count as symbols.");
  addPoints("Patterns", patterns.max, total,
    `Minus ${patterns.penalty} for repeated characters (aaa), ` +
    `minus ${patterns.penalty} for a sequence (abc, 321).`);
  addPoints("Distinct characters", distinct.max, total,
    `Scales up to ${distinct.full_at} different characters.`);

  for (const cap of meta.caps) {
    addRule($("caps"), cap.applies_to, `max ${cap.max}`);
  }
  for (const band of labelBands(meta)) {
    const last = band.next === null ? meta.max_score : band.next - 1;
    addRule($("bands"), band.label, `${band.floor} to ${last}`);
  }
}

function renderPassword(result, meta) {
  setText($("score"), result.score);
  setText($("score-label"), result.label);
  renderBar(result, meta);
  $("common-banner").hidden = !result.in_common_list;
  setText($("length"), result.length);
  const types = result.character_classes.map((key) => meta.class_names[key]);
  setList($("classes"), types.length ? types : ["n/a"]);
  setList($("issues"), result.issues.length ? result.issues : ["No problems found"]);
  for (const estimate of result.estimates) {
    setText($(`time-${estimate.scenario}`), estimate.average_time);
  }
}

function setupPassword(meta) {
  const input = $("password");
  const show = $("password-show");
  $("score-max").textContent = meta.max_score;
  setupBar(meta);
  setupEstimates(meta);
  setupScoring(meta);

  const check = makeChecker(
    "password",
    "/api/password",
    () => (input.value === "" ? null : { password: input.value }),
    (result) => renderPassword(result, meta),
  );
  input.addEventListener("input", check);

  show.addEventListener("click", () => {
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    show.setAttribute("aria-pressed", String(visible));
    show.textContent = visible ? "Hide" : "Show";
  });

  $("password-clear").addEventListener("click", () => {
    input.value = "";
    check();
    input.focus();
  });

  check(); // something may have been typed before the page finished loading
}

// Hash panel

function renderHash(result) {
  const tier = TIERS[result.tier];
  setText($("badge"), tier.text);
  $("badge").dataset.level = tier.level;
  $("candidates").replaceChildren(...result.candidates.map((candidate) => {
    const row = el("div", undefined, "card");
    row.append(el("dt", candidate.algorithm), el("dd", candidate.reason));
    return row;
  }));
  setList($("notes"), result.notes);
}

function setupHash(meta) {
  const input = $("hash");
  const select = $("algorithm");
  for (const algorithm of meta.algorithms) {
    const option = el("option", algorithm.name);
    // the key, because a name like "md5crypt ($1$)" is only for
    // reading and the server does not accept it
    option.value = algorithm.key;
    select.append(option);
  }

  const check = makeChecker(
    "hash",
    "/api/hash",
    () => {
      // a hash copied from a wrapped line can bring line breaks with it
      const hash = input.value.replace(/[\r\n]+/g, "").trim();
      return hash === "" ? null : { hash, algorithm: select.value || null };
    },
    renderHash,
  );
  input.addEventListener("input", check);
  select.addEventListener("change", check);

  for (const chip of document.querySelectorAll("[data-hash]")) {
    chip.addEventListener("click", () => {
      input.value = chip.dataset.hash;
      check();
    });
  }

  check();
}

// Tabs

function setupTabs() {
  const tabs = Array.from(document.querySelectorAll("[role=tab]"));

  const select = (chosen) => {
    for (const tab of tabs) {
      const selected = tab === chosen;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      $(tab.getAttribute("aria-controls")).hidden = !selected;
    }
  };

  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", (event) => {
      const target = {
        ArrowRight: tabs[(i + 1) % tabs.length],
        ArrowLeft: tabs[(i + tabs.length - 1) % tabs.length],
        Home: tabs[0],
        End: tabs[tabs.length - 1],
      }[event.key];
      if (!target) return;
      event.preventDefault();
      select(target);
      target.focus();
    });
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  setupTheme();
  setupTabs();
  try {
    const meta = await request("/api/meta");
    $("version").textContent = `v${meta.version}`;
    setupPassword(meta);
    setupHash(meta);
  } catch (err) {
    $("load-error").textContent = err.message;
    $("load-error").hidden = false;
  }
});
