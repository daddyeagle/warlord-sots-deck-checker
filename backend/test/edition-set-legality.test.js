const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const cards = [
  { name: 'Leader', type: 'Character', subtype: 'Warlord', editions: ['Ancients'], printInfos: [] },
  { name: 'Set Card', type: 'Action', editions: ['Other'], printInfos: [
    { set: 'Other Set', rarity: 'Common' },
    { set: 'Temple of Lore (ToL)', rarity: 'Rare' }
  ] },
  { name: 'Edition Card', type: 'Action', editions: ['Ancients'], printInfos: [] },
  { name: 'Outside Card', type: 'Action', editions: ['Other'], printInfos: [] }
];

async function loadChecker(page, ruleset, cardFetch) {
  const html = fs.readFileSync(path.join(__dirname, '../public', page), 'utf8');
  const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
  const element = () => ({
    value: '', innerHTML: '', textContent: '', style: {}, dataset: {},
    classList: { add() {}, remove() {} },
    appendChild() {}, addEventListener() {}
  });
  const elements = {
    'discord-user-info': element(),
    'discord-login-btn': element(),
    'user-decks-section': element(),
    'ruleset-select': element(),
    'sa-wl-input': element(),
    'main-deck-input': element(),
    results: element(),
    'backup-card-dot': element()
  };
  elements['ruleset-select'].value = 'test';
  const document = {
    getElementById: id => elements[id] || null,
    createElement: element,
    addEventListener() {},
    body: { appendChild() {} }
  };
  const window = { location: { pathname: '/', origin: 'http://localhost' } };
  const config = { rulesets: { test: ruleset } };
  const fetch = async url => {
    if (url.endsWith('/api/auth/success')) return { ok: false };
    if (url.endsWith('/api/cards') || url.endsWith('/events/Carddata.json')) {
      return cardFetch ? cardFetch(url) : { ok: true, json: async () => cards };
    }
    if (url.includes('/api/config?')) return { ok: true, json: async () => config };
    if (url.includes('/events/event_list.json?')) return { ok: true, json: async () => [] };
    throw new Error(`Unexpected request: ${url}`);
  };
  const context = vm.createContext({ window, document, fetch, console, setTimeout });
  vm.runInContext(`${script}
    globalThis.checker = { loadAppData, isEditionLegal, checkRestrictions, getCard: name => cardDatabase[name] };
  `, context, { filename: page });
  const loaded = await context.checker.loadAppData(1);
  return { checker: context.checker, window, elements, loaded };
}

for (const page of ['index.html', 'events/index.html']) {
  test(`${page}: edition and printing set matches work in deck checks`, async () => {
    const ruleset = {
      editions: ['Ancients', 'Temple of Lore (ToL)'],
      minTotalDeck: 2,
      saRequiredSlots: [],
      restricted: { names: [], sets: [], rarities: [] }
    };
    const { checker, window, elements, loaded } = await loadChecker(page, ruleset);
    assert.equal(loaded, true);
    const setCard = checker.getCard('setcard');
    const editionCard = checker.getCard('editioncard');
    const outsideCard = checker.getCard('outsidecard');

    assert.equal(checker.isEditionLegal(setCard, ruleset.editions, ruleset), true);
    assert.equal(checker.isEditionLegal(setCard, ['Temple of Lore (ToL)'], ruleset), true);
    assert.equal(checker.isEditionLegal(editionCard, ruleset.editions, ruleset), true);
    assert.equal(checker.isEditionLegal(outsideCard, ruleset.editions, ruleset), false);
    assert.equal(checker.isEditionLegal(outsideCard, [], ruleset), true);
    assert.equal(checker.isEditionLegal(setCard, ['Temple of Lore'], ruleset), false);
    assert.equal(checker.isEditionLegal({ isUnknown: true }, [], ruleset), false);
    assert.equal(checker.isEditionLegal({ isWarlord: true, editions: [], sets: [] }, ruleset.editions, { allowAnySetWarlord: true }), true);

    elements['sa-wl-input'].value = '1 Leader';
    elements['main-deck-input'].value = '1 Set Card';
    window.checkDeck();
    assert.match(elements.results.innerHTML, /All cards are edition legal/);
    assert.match(elements.results.innerHTML, /Total legal cards in SA and Main Deck: \*\*2\*\*/);

    elements['main-deck-input'].value = '1 Outside Card';
    window.checkDeck();
    assert.match(elements.results.innerHTML, /Illegal edition cards: Outside Card/);
    assert.match(elements.results.innerHTML, /Total legal cards in SA and Main Deck: \*\*1\*\*/);

    ruleset.restricted.rarities = ['Rare'];
    ruleset.restricted.sets = ['Other Set'];
    assert.equal(checker.checkRestrictions([setCard], ruleset, ruleset.editions).pass, false);
  });

  test(`${page}: uses backend card data without requesting external URLs`, async () => {
    const requests = [];
    const { loaded, checker } = await loadChecker(page, {}, url => {
      requests.push(url);
      return { ok: true, json: async () => cards };
    });
    assert.equal(loaded, true);
    assert.equal(checker.getCard('leader').name, 'Leader');
    assert.deepEqual(requests.map(url => new URL(url).pathname), ['/api/cards']);
  });

  test(`${page}: loads the bundled card database`, async () => {
    const bundledCards = JSON.parse(fs.readFileSync(path.join(__dirname, '../public/events/Carddata.json'), 'utf8'));
    const { loaded, checker } = await loadChecker(page, {}, () => ({
      ok: true, json: async () => bundledCards
    }));
    assert.equal(loaded, true);
    assert.ok(checker.getCard('gothak'));
  });

  for (const failure of ['network', 'invalid-json', 'invalid-data']) {
    test(`${page}: uses bundled cards when backend returns ${failure}`, async () => {
      const requests = [];
      const { loaded, checker } = await loadChecker(page, {}, url => {
        requests.push(url);
        if (url.endsWith('/events/Carddata.json')) return { ok: true, json: async () => cards };
        if (failure === 'network') throw new Error('Network unavailable');
        if (failure === 'invalid-json') return { ok: true, json: async () => { throw new SyntaxError('Not JSON'); } };
        return { ok: true, json: async () => [] };
      });
      assert.equal(loaded, true);
      assert.equal(checker.getCard('leader').name, 'Leader');
      assert.deepEqual(requests.map(url => new URL(url).pathname), ['/api/cards', '/events/Carddata.json']);
    });
  }

  test('card refresh rejects HTML without overwriting cached cards', async () => {
    const source = fs.readFileSync(path.join(__dirname, '../index.js'), 'utf8');
    const updateFunction = source.match(/async function updateCardDatabase\(\) \{[\s\S]*?\n\}/)[0];
    const writes = [];
    const errors = [];
    const context = vm.createContext({
      axios: { get: async () => ({ data: '<html>Not card data</html>' }) },
      fs: { mkdirSync() {}, writeFileSync: (...args) => writes.push(args) },
      path,
      CARDS_REMOTE_URL: 'https://example.test/cards.json',
      CARDS_LOCAL_PATH: '/cards/cards.json',
      console: { log() {}, error: (...args) => errors.push(args) }
    });
    vm.runInContext(`${updateFunction}\nglobalThis.update = updateCardDatabase;`, context);
    await context.update();
    assert.equal(writes.length, 0);
    assert.equal(errors.length, 1);
    context.axios.get = async () => ({ data: cards });
    await context.update();
    assert.equal(writes.length, 1);
    assert.equal(JSON.parse(writes[0][1]).length, cards.length);
  });

  test(`${page}: reports failure if both card sources fail`, async () => {
    const { loaded } = await loadChecker(page, {}, () => ({ ok: false, status: 503 }));
    assert.equal(loaded, false);
  });
}
