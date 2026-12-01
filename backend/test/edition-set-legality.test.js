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

async function loadChecker(page, ruleset) {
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
    if (url === 'https://example.test/cards.json') return { ok: true, json: async () => cards };
    if (url.includes('/api/config?')) return { ok: true, json: async () => config };
    if (url.includes('/events/event_list.json?')) return { ok: true, json: async () => [] };
    throw new Error(`Unexpected request: ${url}`);
  };
  const context = vm.createContext({ window, document, fetch, console, setTimeout });
  vm.runInContext(`${script}
    CARD_DATA_URL = 'https://example.test/cards.json';
    CARD_STATUS.known = ['cards.json'];
    globalThis.checker = { loadAppData, isEditionLegal, checkRestrictions, getCard: name => cardDatabase[name] };
  `, context, { filename: page });
  assert.equal(await context.checker.loadAppData(1), true);
  return { checker: context.checker, window, elements };
}

for (const page of ['index.html', 'events/index.html']) {
  test(`${page}: edition and printing set matches work in deck checks`, async () => {
    const ruleset = {
      editions: ['Ancients', 'Temple of Lore (ToL)'],
      minTotalDeck: 2,
      saRequiredSlots: [],
      restricted: { names: [], sets: [], rarities: [] }
    };
    const { checker, window, elements } = await loadChecker(page, ruleset);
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
}
