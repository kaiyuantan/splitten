'use strict';
// Ugh, the frontend. No framework, just a pile of DOM calls. Why am I the one writing this?!
// Everything goes through h() and textContent, so user text can never become HTML. You're welcome, baka.

const root = document.getElementById('app');
// "S$45.00", not a bare "$" (which could be any dollar).
const amountFmt = new Intl.NumberFormat('en-SG', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const money = (cents) => `${cents < 0 ? '-' : ''}S$${amountFmt.format(Math.abs(cents) / 100)}`;

const state = { me: null, group: null, groupExists: false, members: [], expenses: [], balance: null };

/* ------------------------------------------------------------------ utils */

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// "12.50" -> 1250. Returns null for anything that isn't a plain amount.
function parseMoney(text) {
  const s = String(text).trim();
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  return Number(whole) * 100 + Number(frac.padEnd(2, '0'));
}

// "33.33" -> 3333 basis points
function parsePercentBp(text) {
  const s = String(text).trim();
  if (!/^\d{1,3}(\.\d{1,2})?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  const bp = Number(whole) * 100 + Number(frac.padEnd(2, '0'));
  return bp <= 10000 ? bp : null;
}

const centsToInput = (c) => (c / 100).toFixed(2);
const today = () => {
  const d = new Date();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  return `${d.getFullYear()}-${mm}-${dd}`;
};

function formatDate(iso) {
  const [y, m, d] = iso.split('-').map(Number);
  return new Date(y, m - 1, d).toLocaleDateString('en-SG', { day: 'numeric', month: 'short', year: 'numeric' });
}

async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(`/api${path}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || 'Something went wrong.');
    err.status = res.status;
    throw err;
  }
  return data;
}

function mount(...nodes) {
  root.replaceChildren(...nodes);
}

/* ------------------------------------------------------------------ boot */

async function boot() {
  try {
    const me = await api('/me');
    state.me = me.user;
    state.group = me.group;
    state.groupExists = me.group_exists;
  } catch (err) {
    if (err.status === 401) return renderAuth('login');
    return mount(h('main', { class: 'center' }, h('p', { class: 'error' }, err.message)));
  }
  if (!state.group) return renderGroupGate();
  await refresh();
}

async function refresh() {
  try {
    const [members, expenses, balance] = await Promise.all([
      api('/members'),
      api('/expenses'),
      api('/balance'),
    ]);
    state.members = members.members;
    state.expenses = expenses.expenses;
    state.balance = balance;
    renderMain();
  } catch (err) {
    if (err.status === 401) return renderAuth('login');
    if (err.status === 403) return boot();
    alert(err.message);
  }
}

/* ------------------------------------------------------------------ auth */

function renderAuth(mode, notice) {
  const error = h('p', { class: 'error', role: 'alert' });
  const username = h('input', { id: 'u', name: 'username', autocomplete: 'username', required: true, maxlength: 20 });
  const password = h('input', {
    id: 'p',
    name: 'password',
    type: 'password',
    autocomplete: mode === 'login' ? 'current-password' : 'new-password',
    required: true,
    minlength: mode === 'login' ? 1 : 8,
    maxlength: 128,
  });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, mode === 'login' ? 'Sign in' : 'Create account');

  const form = h(
    'form',
    {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = '';
        submit.disabled = true;
        try {
          await api(mode === 'login' ? '/login' : '/register', {
            method: 'POST',
            body: { username: username.value.trim(), password: password.value },
          });
          await boot();
        } catch (err) {
          error.textContent = err.message;
          submit.disabled = false;
        }
      },
    },
    h('label', { for: 'u' }, 'Username'),
    username,
    h('label', { for: 'p' }, 'Password'),
    password,
    mode === 'register' ? h('p', { class: 'hint' }, '3-20 letters, numbers or underscores. Password: 8+ characters.') : null,
    error,
    submit
  );

  mount(
    h(
      'main',
      { class: 'center' },
      h(
        'section',
        { class: 'card auth' },
        h('h1', { class: 'brand' }, 'SplitTen'),
        h('p', { class: 'lede' }, 'Shared expenses for up to ten people'),
        notice ? h('p', { class: 'hint', role: 'status' }, notice) : null,
        h(
          'div',
          { class: 'tabs', role: 'tablist' },
          h('button', { class: 'tab', role: 'tab', 'aria-selected': String(mode === 'login'), onclick: () => renderAuth('login') }, 'Sign in'),
          h('button', { class: 'tab', role: 'tab', 'aria-selected': String(mode === 'register'), onclick: () => renderAuth('register') }, 'Create account')
        ),
        // Short version. The README has the full Privacy section.
        mode === 'register'
          ? h(
              'p',
              { class: 'notice' },
              h('strong', {}, 'Privacy. '),
              'We store your username, a scrypt-hashed password, and the expenses you add or share in (description, amount, date, who paid). ' +
                'Every member of your group sees the full expense list with usernames. Descriptions are free text, so keep personal details out of them. ' +
                'Your data is kept until you delete your account (Account, then Delete my account). Deleting anonymises you and keeps the expenses, so everyone else’s balances stay correct. If you are the last member, the group and its expenses are removed instead.'
            )
          : null,
        form
      )
    )
  );
  username.focus();
}

/* ------------------------------------------------------------- group gate */

function renderGroupGate() {
  const error = h('p', { class: 'error', role: 'alert' });
  const creating = !state.groupExists;
  const input = h('input', {
    id: 'g',
    required: true,
    autocomplete: 'off',
    maxlength: creating ? 50 : 8,
    placeholder: creating ? 'e.g. Flat 12B' : 'ABCD2345',
  });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, creating ? 'Create group' : 'Join group');

  const form = h(
    'form',
    {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = '';
        submit.disabled = true;
        try {
          if (creating) await api('/group', { method: 'POST', body: { name: input.value } });
          else await api('/group/join', { method: 'POST', body: { invite_code: input.value } });
          await boot();
        } catch (err) {
          error.textContent = err.message;
          submit.disabled = false;
        }
      },
    },
    h('label', { for: 'g' }, creating ? 'Group name' : 'Invite code'),
    input,
    error,
    submit
  );

  mount(
    h(
      'main',
      { class: 'center' },
      h(
        'section',
        { class: 'card auth' },
        h('h1', { class: 'brand' }, creating ? 'Start the group' : 'Join the group'),
        h(
          'p',
          { class: 'lede' },
          creating
            ? 'You are the first one here. Name the group, then share its invite code'
            : 'Enter the invite code from a member to see expenses and your balance'
        ),
        form,
        h(
          'div',
          { class: 'row-actions' },
          h('button', { class: 'btn link', onclick: openAccountDialog }, 'Account and data'),
          h('button', { class: 'btn link', onclick: logout }, 'Sign out')
        )
      )
    )
  );
  input.focus();
}

async function logout() {
  await api('/logout', { method: 'POST' }).catch(() => {});
  state.me = null;
  renderAuth('login');
}

/* ------------------------------------------------------------------- main */

function renderMain() {
  const net = state.balance.net_cents;
  const netLabel = net > 0 ? 'You are owed' : net < 0 ? 'You owe' : 'All settled up';
  const netTone = net > 0 ? 'pos' : net < 0 ? 'neg' : 'zero';

  const people = state.balance.people.map((p) => {
    const text = p.cents > 0 ? `owes you ${money(p.cents)}` : p.cents < 0 ? `you owe ${money(-p.cents)}` : 'settled up';
    const former = !state.members.some((m) => m.id === p.user_id);
    return h(
      'li',
      { class: 'person' },
      h('div', {}, h('strong', {}, former ? `${p.username} (left the group)` : p.username), h('span', { class: p.cents > 0 ? 'pos' : p.cents < 0 ? 'neg' : 'muted' }, text)),
      p.cents !== 0
        ? h('button', { class: 'btn small', onclick: () => openSettleDialog(p) }, 'Settle up')
        : null
    );
  });

  const expenseItems = state.expenses.map(expenseRow);

  mount(
    h(
      'header',
      { class: 'topbar' },
      h('div', {}, h('span', { class: 'brand small' }, 'SplitTen'), h('span', { class: 'group-name' }, state.group.name)),
      h(
        'div',
        { class: 'topbar-right' },
        h(
          'button',
          {
            class: 'btn small ghost',
            title: 'Copy invite code',
            onclick: async (e) => {
              // Grab the button BEFORE the await. currentTarget is null afterwards. Ugh, browsers, honestly!
              const btn = e.currentTarget;
              try {
                await navigator.clipboard.writeText(state.group.invite_code);
                btn.textContent = 'Copied';
                setTimeout(() => (btn.textContent = `Invite code: ${state.group.invite_code}`), 1200);
              } catch {
                /* clipboard blocked, the code is right there on the button anyway */
              }
            },
          },
          `Invite code: ${state.group.invite_code}`
        ),
        h('span', { class: 'muted' }, state.me.username),
        h('button', { class: 'btn small ghost', onclick: openAccountDialog }, 'Account'),
        h('button', { class: 'btn small ghost', onclick: logout }, 'Sign out')
      )
    ),
    h(
      'main',
      { class: 'layout' },
      h(
        'section',
        { class: 'card balance' },
        h('h2', {}, 'Your balance'),
        h('p', { class: 'net-label' }, netLabel),
        h('p', { class: `net-figure ${netTone}` }, money(Math.abs(net))),
        h('p', { class: 'hint' }, 'Balances are only visible to signed-in members of this group.'),
        people.length ? h('ul', { class: 'people' }, people) : h('p', { class: 'muted' }, 'You are the only member so far. Share the invite code.')
      ),
      h(
        'section',
        { class: 'card expenses' },
        h(
          'div',
          { class: 'section-head' },
          h('h2', {}, 'Expenses'),
          h('button', { class: 'btn primary', onclick: () => openExpenseDialog(null) }, 'Add expense')
        ),
        expenseItems.length
          ? h('ul', { class: 'expense-list' }, expenseItems)
          : h('p', { class: 'empty' }, 'No expenses yet. Add the first one.')
      )
    )
  );
}

function expenseRow(e) {
  const isSettlement = e.split_type === 'settlement';
  const title = isSettlement ? `${e.paid_by_name} paid ${e.shares[0] ? e.shares[0].username : '?'}` : e.description;
  const kind = isSettlement
    ? 'Payment'
    : e.split_type === 'equal'
      ? `Split equally between ${e.shares.length}`
      : e.split_type === 'exact'
        ? `Exact amounts, ${e.shares.length} people`
        : `By percentage, ${e.shares.length} people`;
  const meta = isSettlement ? `${formatDate(e.expense_date)}` : `${e.paid_by_name} paid · ${formatDate(e.expense_date)} · ${kind}`;

  return h(
    'li',
    { class: `expense ${isSettlement ? 'settlement' : ''}` },
    // The dotted leader between title and amount is this app's ledger signature.
    h('div', { class: 'expense-line' }, h('strong', {}, title), h('span', { class: 'leader', 'aria-hidden': 'true' }), h('span', { class: 'amount' }, money(e.amount_cents))),
    h('span', { class: 'expense-meta' }, meta),
    h(
      'div',
      { class: 'row-actions' },
      isSettlement ? null : h('button', { class: 'btn small ghost', onclick: () => openExpenseDialog(e) }, 'Edit'),
      h(
        'button',
        {
          class: 'btn small ghost danger',
          onclick: async () => {
            if (!confirm(`Delete "${title}"? This changes everyone's balances.`)) return;
            try {
              await api(`/expenses/${e.id}`, { method: 'DELETE' });
              await refresh();
            } catch (err) {
              alert(err.message);
            }
          },
        },
        'Delete'
      )
    )
  );
}

/* ---------------------------------------------------------------- dialogs */

function showDialog(title, body) {
  const dialog = h(
    'dialog',
    { class: 'dialog' },
    h('div', { class: 'section-head' }, h('h2', {}, title), h('button', { class: 'btn small ghost', type: 'button', onclick: () => dialog.close() }, 'Close')),
    body
  );
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

function openExpenseDialog(existing) {
  // Former members who are on THIS expense stay in the list, so saving never drops their share
  // or switches the payer. They can't be added to other expenses.
  const people = state.members.map((m) => ({ id: m.id, username: m.username, former: false }));
  if (existing) {
    const known = new Set(people.map((p) => p.id));
    const addFormer = (id, username) => {
      if (known.has(id)) return;
      known.add(id);
      people.push({ id, username, former: true });
    };
    addFormer(existing.paid_by, existing.paid_by_name);
    for (const s of existing.shares) addFormer(s.user_id, s.username);
  }
  const label = (m) => (m.former ? `${m.username} (left the group)` : m.username);
  const memberById = new Map(people.map((m) => [m.id, m]));
  const form = {
    type: existing ? existing.split_type : 'equal',
    rows: new Map(),
  };
  for (const m of people) {
    const share = existing && existing.shares.find((s) => s.user_id === m.id);
    let value = '';
    if (share && existing.split_type === 'exact') value = centsToInput(share.input_value);
    if (share && existing.split_type === 'percent') value = (share.input_value / 100).toFixed(2);
    form.rows.set(m.id, { checked: existing ? !!share : true, value });
  }

  const error = h('p', { class: 'error', role: 'alert' });
  const description = h('input', { id: 'e-desc', required: true, maxlength: 100, value: existing ? existing.description : '', placeholder: 'Dinner, groceries, taxi...' });
  const amount = h('input', { id: 'e-amt', required: true, inputmode: 'decimal', value: existing ? centsToInput(existing.amount_cents) : '', placeholder: '0.00' });
  const date = h('input', { id: 'e-date', type: 'date', required: true, value: existing ? existing.expense_date : today() });
  const paidBy = h(
    'select',
    { id: 'e-paid' },
    people.map((m) => h('option', { value: m.id, selected: m.id === (existing ? existing.paid_by : state.me.id) }, label(m)))
  );
  const typeSelect = h(
    'select',
    {
      id: 'e-type',
      onchange: () => {
        form.type = typeSelect.value;
        // Old numbers mean nothing in the new mode (45.00 dollars is not 45.00 percent, baka).
        for (const row of form.rows.values()) row.value = '';
        renderParticipants();
      },
    },
    h('option', { value: 'equal', selected: form.type === 'equal' }, 'Equally'),
    h('option', { value: 'exact', selected: form.type === 'exact' }, 'Exact amounts'),
    h('option', { value: 'percent', selected: form.type === 'percent' }, 'Percentages')
  );

  const participants = h('div', { class: 'participants' });
  const summary = h('p', { class: 'hint', 'aria-live': 'polite' });

  function updateSummary() {
    const total = parseMoney(amount.value);
    const checked = [...form.rows.entries()].filter(([, r]) => r.checked);
    if (form.type === 'equal') {
      summary.textContent =
        total && checked.length ? `${money(Math.floor(total / checked.length))} each, rounded cents go to the first people.` : '';
    } else if (form.type === 'exact') {
      const sum = checked.reduce((acc, [, r]) => acc + (parseMoney(r.value) || 0), 0);
      const left = (total || 0) - sum;
      summary.textContent = `Assigned ${money(sum)} of ${money(total || 0)}. ${left === 0 ? 'Adds up' : `${money(Math.abs(left))} ${left > 0 ? 'left to assign' : 'over'}`}`;
    } else {
      const bp = checked.reduce((acc, [, r]) => acc + (parsePercentBp(r.value) || 0), 0);
      summary.textContent = `Total ${(bp / 100).toFixed(2)}% of 100%.`;
    }
  }

  function renderParticipants() {
    participants.replaceChildren(
      ...people.map((m) => {
        const row = form.rows.get(m.id);
        const check = h('input', {
          type: 'checkbox',
          id: `e-p-${m.id}`,
          checked: row.checked,
          onchange: () => {
            row.checked = check.checked;
            renderParticipants();
          },
        });
        const valueInput =
          form.type !== 'equal' && row.checked
            ? h('input', {
                class: 'value',
                inputmode: 'decimal',
                'aria-label': `${label(m)} ${form.type === 'exact' ? 'amount' : 'percent'}`,
                placeholder: form.type === 'exact' ? '0.00' : '0',
                value: row.value,
                oninput: (ev) => {
                  row.value = ev.target.value;
                  updateSummary();
                },
              })
            : null;
        return h('div', { class: 'participant' }, h('label', { for: `e-p-${m.id}` }, check, label(m)),valueInput, form.type === 'percent' && valueInput ? h('span', { class: 'muted' }, '%') : null);
      })
    );
    updateSummary();
  }
  amount.addEventListener('input', updateSummary);
  renderParticipants();

  const submit = h('button', { class: 'btn primary', type: 'submit' }, existing ? 'Save changes' : 'Add expense');

  const formEl = h(
    'form',
    {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = '';
        const cents = parseMoney(amount.value);
        if (!cents || cents < 1) return (error.textContent = 'Enter an amount like 12.50.');
        const picked = [...form.rows.entries()].filter(([, r]) => r.checked);
        if (!picked.length) return (error.textContent = 'Pick at least one person.');
        const splits = [];
        for (const [userId, r] of picked) {
          if (form.type === 'equal') splits.push({ user_id: userId });
          else if (form.type === 'exact') {
            const v = parseMoney(r.value);
            if (v === null) return (error.textContent = `Enter an amount for ${memberById.get(userId).username}.`);
            splits.push({ user_id: userId, value: v });
          } else {
            const bp = parsePercentBp(r.value);
            if (bp === null) return (error.textContent = `Enter a percentage for ${memberById.get(userId).username}.`);
            splits.push({ user_id: userId, value: bp / 100 });
          }
        }
        submit.disabled = true;
        try {
          await api(existing ? `/expenses/${existing.id}` : '/expenses', {
            method: existing ? 'PUT' : 'POST',
            body: {
              description: description.value,
              amount_cents: cents,
              date: date.value,
              paid_by: Number(paidBy.value),
              split_type: form.type,
              splits,
            },
          });
          dialog.close();
          await refresh();
        } catch (err) {
          error.textContent = err.message;
          submit.disabled = false;
        }
      },
    },
    h('label', { for: 'e-desc' }, 'What was it for?'),
    description,
    h('div', { class: 'two' }, h('div', { class: 'stack' }, h('label', { for: 'e-amt' }, 'Amount (SGD)'), amount), h('div', { class: 'stack' }, h('label', { for: 'e-date' }, 'Date'), date)),
    h('div', { class: 'two' }, h('div', { class: 'stack' }, h('label', { for: 'e-paid' }, 'Paid by'), paidBy), h('div', { class: 'stack' }, h('label', { for: 'e-type' }, 'Split'), typeSelect)),
    h('fieldset', {}, h('legend', {}, 'Split between'), participants, summary),
    error,
    submit
  );

  const dialog = showDialog(existing ? 'Edit expense' : 'Add expense', formEl);
  description.focus();
}

/* ---------------------------------------------------------------- account */

function openAccountDialog() {
  const dialog = showDialog(
    'Your account',
    h(
      'div',
      { class: 'stack' },
      h('p', { class: 'hint' }, `Signed in as ${state.me.username}.`),
      h('p', {}, 'Download a JSON copy of your account, your group name, and every expense you paid or share in.'),
      h('a', { class: 'btn', href: '/api/me/export', download: 'splitten-export.json' }, 'Download my data'),
      h(
        'p',
        { class: 'hint' },
        'Deleting your account signs you out everywhere and removes you from the group. Your name is replaced with a placeholder. ' +
          'Expenses stay, so other members’ balances stay correct. If you are the last member, the group and all its expenses are removed instead, including any balances still owed. This cannot be undone.'
      ),
      h('button', { class: 'btn danger', onclick: () => { dialog.close(); openDeleteDialog(); } }, 'Delete my account')
    )
  );
}

function openDeleteDialog() {
  const error = h('p', { class: 'error', role: 'alert' });
  const password = h('input', { id: 'd-pass', type: 'password', autocomplete: 'current-password', required: true, maxlength: 128 });
  const submit = h('button', { class: 'btn danger-solid', type: 'submit' }, 'Delete my account');

  const formEl = h(
    'form',
    {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = '';
        submit.disabled = true;
        try {
          await api('/me', { method: 'DELETE', body: { password: password.value } });
          dialog.close();
          state.me = null;
          state.group = null;
          renderAuth('login', 'Your account has been deleted.');
        } catch (err) {
          error.textContent = err.message;
          password.value = '';
          password.focus();
          submit.disabled = false;
        }
      },
    },
    h('p', { class: 'hint' }, 'Confirm with your password. You will be signed out on every device, and this cannot be undone.'),
    h('label', { for: 'd-pass' }, 'Password'),
    password,
    error,
    submit
  );

  const dialog = showDialog('Delete my account', formEl);
  password.focus();
}

function openSettleDialog(person) {
  const error = h('p', { class: 'error', role: 'alert' });
  const youOwe = person.cents < 0;
  // A former member with a balance is not in state.members, so add them as an option.
  const people = state.members.map((m) => ({ id: m.id, username: m.username, former: false }));
  if (!people.some((m) => m.id === person.user_id)) people.push({ id: person.user_id, username: person.username, former: true });
  const memberOptions = (selectedId) =>
    people.map((m) => h('option', { value: m.id, selected: m.id === selectedId }, m.former ? `${m.username} (left the group)` : m.username));
  const from = h('select', { id: 's-from' }, memberOptions(youOwe ? state.me.id : person.user_id));
  const to = h('select', { id: 's-to' }, memberOptions(youOwe ? person.user_id : state.me.id));
  const amount = h('input', { id: 's-amt', required: true, inputmode: 'decimal', value: centsToInput(Math.abs(person.cents)) });
  const date = h('input', { id: 's-date', type: 'date', required: true, value: today() });
  const submit = h('button', { class: 'btn primary', type: 'submit' }, 'Record payment');

  const formEl = h(
    'form',
    {
      class: 'stack',
      onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = '';
        const cents = parseMoney(amount.value);
        if (!cents || cents < 1) return (error.textContent = 'Enter an amount like 12.50.');
        if (from.value === to.value) return (error.textContent = 'Pick two different people.');
        submit.disabled = true;
        try {
          await api('/settlements', {
            method: 'POST',
            body: { from_user: Number(from.value), to_user: Number(to.value), amount_cents: cents, date: date.value },
          });
          dialog.close();
          await refresh();
        } catch (err) {
          error.textContent = err.message;
          submit.disabled = false;
        }
      },
    },
    h('p', { class: 'hint' }, 'Records a payment that already happened (cash, PayNow, whatever). It cancels out debt.'),
    h('div', { class: 'two' }, h('div', { class: 'stack' }, h('label', { for: 's-from' }, 'Who paid'), from), h('div', { class: 'stack' }, h('label', { for: 's-to' }, 'Paid to'), to)),
    h('div', { class: 'two' }, h('div', { class: 'stack' }, h('label', { for: 's-amt' }, 'Amount (SGD)'), amount), h('div', { class: 'stack' }, h('label', { for: 's-date' }, 'Date'), date)),
    error,
    submit
  );
  const dialog = showDialog('Settle up', formEl);
}

boot();
