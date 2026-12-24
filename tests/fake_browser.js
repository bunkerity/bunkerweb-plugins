// What the script of the Cloudflare page needs of a browser, of jQuery and of DataTables.
//
// Reads { script, tables, steps } as JSON: the rows of each table as their data-* attributes, then what the user does, either the fields
// they change or "reset". Prints what the page shows once loaded, then after each step.

const { script, tables, steps } = JSON.parse(
  require("fs").readFileSync(0, "utf8"),
);

const search = [];
const ready = new Set();
const listeners = {};
const page = { shown: false, counts: {}, rows: {} };
const nodes = Object.entries(tables).map(([id, rows]) => ({
  id,
  aoData: rows.map((dataset) => ({ nTr: { dataset } })),
}));

// Like DataTables, it only looks at the filter when it is told to draw.
function draw(table) {
  const settings = { nTable: table, aoData: table.aoData };
  page.rows[table.id] = table.aoData
    .filter((_row, index) => search.every((keep) => keep(settings, [], index)))
    .map((row) => row.nTr.dataset.text);
}

const empty = () => ({
  text: { value: "" },
  zone: { value: "" },
  only: { checked: false },
});
const form = {
  elements: empty(),
  addEventListener: (type, listener) => (listeners[type] = listener),
  classList: { remove: (name) => (page.shown = name === "d-none") },
  querySelector: (selector) => ({
    set textContent(count) {
      page.counts[/data-count="(.+)"/.exec(selector)[1]] = count;
    },
  }),
};

const jQuery = (target) => ({
  on: (type, listener) => (listeners[type] = listener),
  DataTable: () => ({
    draw() {
      draw(target);
      return this;
    },
    rows: ({ search }) => ({
      count: () =>
        search === "applied"
          ? page.rows[target.id].length
          : target.aoData.length,
    }),
  }),
});
jQuery.fn = {
  dataTable: { ext: { search }, isDataTable: ({ id }) => ready.has(id) },
};

global.window = { jQuery, addEventListener: (_type, listener) => listener() };
global.document = {
  getElementById: () => form,
  querySelectorAll: (selector) =>
    nodes.filter(({ id }) => selector.includes(`#${id}`)),
};

async function main() {
  const shown = [];
  const show = async () => {
    await new Promise((resolve) => setTimeout(resolve));
    shown.push(structuredClone(page));
  };

  new Function(script)();
  // The UI only turns the tables into DataTables after that.
  for (const table of nodes) {
    ready.add(table.id);
    draw(table);
  }
  listeners["init.dt"]();
  await show();

  for (const step of steps) {
    if (step === "reset") {
      listeners.reset();
      for (const [name, field] of Object.entries(empty()))
        Object.assign(form.elements[name], field);
    } else {
      for (const [name, field] of Object.entries(step))
        Object.assign(form.elements[name], field);
      listeners.input();
    }
    nodes
      .filter(({ id }) => !(id in page.counts))
      .forEach((table) => draw(table));
    await show();
  }
  console.log(JSON.stringify(shown));
}

main();
