const $ = (selector) => document.querySelector(selector);
const grid = $('#profile-grid');
const filter = $('#status-filter');
const ageScreen = $('#age-screen');
const authDialog = $('#login-dialog');
const authForm = $('#auth-form');
const authMessage = $('#auth-message');
const invitations = [];
let account = null;
let csrf = '';
let profiles = [];
let selectedProfile = null;
let authMode = 'login';
let inviteIds = new Set();

function escapeHTML(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
}
async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set('Content-Type', 'application/json');
  if (options.method && options.method !== 'GET') {
    // Tabs on the same browser share one session cookie. If two tabs were
    // opened before that cookie existed, their first CSRF tokens can differ.
    // Refresh the token from the session cookie immediately before each write.
    const sessionResponse = await fetch('/api/session', {credentials: 'same-origin'});
    if (sessionResponse.ok) {
      const sessionData = await sessionResponse.json();
      csrf = sessionData.csrf || csrf;
    }
    headers.set('X-CSRFToken', csrf);
  }
  const response = await fetch(path, {...options, headers, credentials: 'same-origin'});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || 'Une erreur est survenue. Réessaie.');
  return data;
}
function notify(title, body) {
  if ('Notification' in window && Notification.permission === 'granted') new Notification(title, {body});
}
function photoMarkup(profile, large = false) {
  const src = profile.photos?.[0];
  return src ? `<img class="profile-photo" src="${escapeHTML(src)}" alt="Photo de ${escapeHTML(profile.name)}">` : `<span class="profile-initial ${large?'large':''}">${escapeHTML(profile.initial || profile.name?.[0] || '?')}</span>`;
}
function renderProfiles() {
  if (!account) {
    grid.innerHTML = '<div class="empty-state"><p>Connecte-toi pour découvrir les profils et voir qui est en ligne.</p><button class="button primary" id="profiles-login">Connexion / Inscription</button></div>';
    $('#profiles-login').addEventListener('click', () => { setAuthMode('register'); authDialog.showModal(); });
    return;
  }
  const shown = profiles.filter(p => filter.value === 'all' || (filter.value === 'online') === p.online);
  if (!shown.length) {
    grid.innerHTML = '<div class="empty-state">Aucun profil pour le moment. Reviens un peu plus tard.</div>';
    return;
  }
  grid.innerHTML = shown.map(p => `<article class="profile-card" data-id="${p.id}" tabindex="0" role="button" aria-label="Voir le profil de ${escapeHTML(p.name)}"><div class="profile-art" style="--tone:${p.tone}">${photoMarkup(p)}<span class="status ${p.online?'':'offline'}"><i class="status-dot"></i>${p.online?'En ligne':'Hors ligne'}</span></div><div class="profile-info"><div class="profile-name"><h3>${escapeHTML(p.name)}</h3><span>${p.age} ans</span></div><p class="profile-location">⌖ ${escapeHTML(p.city)}${p.area?' · '+escapeHTML(p.area):''}</p><p class="profile-bio">${escapeHTML(p.bio)}</p></div><button class="message-button" type="button" data-id="${p.id}"><span>↗</span>Voir le profil</button></article>`).join('');
  grid.querySelectorAll('.profile-card').forEach(card => {
    card.addEventListener('click', () => openProfile(card.dataset.id));
    card.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openProfile(card.dataset.id); } });
  });
  grid.querySelectorAll('.message-button').forEach(button => button.addEventListener('click', event => { event.stopPropagation(); openProfile(button.dataset.id); }));
}
function renderGallery(profile, index = 0) {
  const photos = profile.photos || [];
  const gallery = $('#detail-gallery');
  gallery.style.background = profile.tone;
  gallery.innerHTML = photos.length ? `<img src="${escapeHTML(photos[index])}" alt="Photo ${index+1} de ${escapeHTML(profile.name)}">` : `<span class="profile-initial large">${escapeHTML(profile.initial)}</span><p>Ce membre n’a pas encore ajouté de photo.</p>`;
  $('#detail-thumbs').innerHTML = photos.map((photo, i) => `<button class="thumb ${i===index?'selected':''}" data-index="${i}" aria-label="Voir la photo ${i+1}"><img src="${escapeHTML(photo)}" alt=""></button>`).join('');
  $('#detail-thumbs').querySelectorAll('.thumb').forEach(button => button.addEventListener('click', () => renderGallery(profile, Number(button.dataset.index))));
}
function renderSideProfiles(exceptId) {
  const others = profiles.filter(p => String(p.id) !== String(exceptId));
  $('#side-profiles').innerHTML = others.map(p => `<button type="button" class="side-profile" data-id="${p.id}"><span class="side-avatar" style="--tone:${p.tone}">${photoMarkup(p)}</span><span class="side-copy"><b>${escapeHTML(p.name)}, ${p.age}</b><small>${escapeHTML(p.area || p.city)}</small><small class="side-presence ${p.online?'':'away'}">● ${p.online?'En ligne':'Hors ligne'}</small></span></button>`).join('') || '<p class="empty-state">Pas encore d’autres profils.</p>';
  $('#side-profiles').querySelectorAll('.side-profile').forEach(button => button.addEventListener('click', () => openProfile(button.dataset.id)));
}
async function openProfile(id) {
  try {
    const result = await api(`/api/profiles/${id}`);
    selectedProfile = {...result.profile, tone:`linear-gradient(145deg,hsl(${(Number(id)*43+275)%360} 26% 27%),hsl(${(Number(id)*43+345)%360} 65% 59%))`};
    const p = selectedProfile;
    $('#detail-name').textContent = `${p.name}, ${p.age} ans`;
    $('#detail-place').textContent = `⌖ ${p.city}${p.area?' · '+p.area:''}`;
    $('#detail-bio').textContent = p.bio || 'Cette personne n’a pas encore ajouté de description.';
    $('#detail-status').className = `status ${p.online?'':'offline'}`;
    $('#detail-status').innerHTML = `<i class="status-dot"></i>${p.online?'En ligne':'Hors ligne'}`;
    renderGallery(p); renderSideProfiles(p.id); $('#detail-dialog').showModal();
  } catch (error) { alert(error.message); }
}
function renderInvitations() {
  const list = $('#invite-list');
  const pending = invitations.filter(item => item.status === 'pending' && item.incoming).length;
  $('#invite-count').textContent = String(pending);
  if (!invitations.length) { list.innerHTML = '<p class="empty-state">Aucune invitation pour le moment.</p>'; return; }
  list.innerHTML = invitations.map(invite => `<article class="invite-card"><div><b>${escapeHTML(invite.fromName)} → ${escapeHTML(invite.toName)}</b><p>${escapeHTML(invite.date)} à ${escapeHTML(invite.time)}</p>${invite.message?`<p>${escapeHTML(invite.message)}</p>`:''}<small class="invite-state">${invite.status==='pending'?'En attente de réponse':invite.status==='accepted'?'Invitation acceptée':'Invitation refusée'}</small></div>${invite.incoming&&invite.status==='pending'?`<div class="invite-actions"><button class="accept-invite" data-id="${invite.id}">Accepter</button><button class="decline-invite" data-id="${invite.id}">Refuser</button></div>`:''}</article>`).join('');
  list.querySelectorAll('.accept-invite').forEach(button => button.addEventListener('click', () => answerInvite(button.dataset.id, 'accepted')));
  list.querySelectorAll('.decline-invite').forEach(button => button.addEventListener('click', () => answerInvite(button.dataset.id, 'declined')));
}
async function refreshInvitations() {
  if (!account) { invitations.length = 0; renderInvitations(); return; }
  try {
    const data = await api('/api/invitations');
    for (const invite of data.invitations) {
      if (invite.incoming && invite.status === 'pending' && inviteIds.size && !inviteIds.has(invite.id)) notify('Nouvelle invitation', `${invite.fromName} t’a proposé un rendez-vous.`);
    }
    inviteIds = new Set(data.invitations.map(i => i.id));
    invitations.splice(0, invitations.length, ...data.invitations);
    renderInvitations();
  } catch (error) { console.warn(error); }
}
async function answerInvite(id, status) {
  try { await api(`/api/invitations/${id}/answer`, {method:'POST',body:JSON.stringify({status})}); await refreshInvitations(); notify('Réponse envoyée', status === 'accepted' ? 'Invitation acceptée.' : 'Invitation refusée.'); }
  catch (error) { alert(error.message); }
}
async function refreshProfiles() {
  if (!account) { profiles = []; renderProfiles(); return; }
  try {
    const data = await api('/api/profiles');
    profiles = data.profiles.map((p, i) => ({...p, tone:`linear-gradient(145deg,hsl(${(i*43+275)%360} 26% 27%),hsl(${(i*43+345)%360} 65% 59%))`}));
    const count = profiles.filter(p => p.online).length;
    $('#hero-count').textContent = `${count} personne${count===1?'':'s'}`;
    renderProfiles();
  } catch (error) { grid.innerHTML = `<div class="empty-state">${escapeHTML(error.message)}</div>`; }
}
function setAccount(member) {
  account = member;
  const button = $('#login-button');
  button.textContent = member ? `Déconnexion · ${member.name}` : 'Connexion / Inscription';
  $('#inbox-button').hidden = !member;
  $('#admin-button').hidden = !member?.is_admin;
  refreshProfiles(); refreshInvitations();
}
function setAuthMode(mode) {
  authMode = mode;
  document.querySelectorAll('.auth-tab').forEach(tab => tab.classList.toggle('active', tab.dataset.mode === mode));
  $('#auth-title').textContent = mode === 'register' ? 'Créer un compte' : 'Connexion';
  for (const id of ['name-field','age-field','city-field','area-field','bio-field','photo-field','adult-field']) $(`#${id}`).classList.toggle('hidden', mode !== 'register');
  for (const name of ['name','age','city','area','bio','photos','adult']) { const field = authForm.elements[name]; if (field) field.required = mode === 'register' && ['name','age','adult'].includes(name); }
  authForm.elements.phone.required = true;
  authForm.elements.password.autocomplete = mode === 'register' ? 'new-password' : 'current-password';
  $('.auth-submit').textContent = mode === 'register' ? 'Créer mon compte' : 'Se connecter';
  authMessage.textContent = '';
}
document.querySelectorAll('.auth-tab').forEach(tab => tab.addEventListener('click', () => setAuthMode(tab.dataset.mode)));
$('#login-button').addEventListener('click', async () => {
  if (account) {
    try { await api('/api/logout', {method:'POST',body:'{}'}); setAccount(null); }
    catch (error) { alert(error.message); }
    return;
  }
  setAuthMode('login'); authDialog.showModal();
});
authForm.addEventListener('submit', async event => {
  event.preventDefault(); authMessage.textContent = '';
  const data = new FormData(authForm);
  try {
    let result;
    if (authMode === 'register') {
      const phone = String(data.get('phone') || '').replace(/[\s().-]/g, '');
      if (!/^\+?[0-9]{8,15}$/.test(phone)) throw new Error('Entre un numéro de téléphone valide.');
      result = await api('/api/register', {method:'POST',body:data});
    } else {
      result = await api('/api/login', {method:'POST',body:JSON.stringify({phone:data.get('phone'),password:data.get('password')})});
    }
    setAccount(result.member); authDialog.close(); authForm.reset();
    if ('Notification' in window && Notification.permission === 'default') Notification.requestPermission().catch(()=>{});
  } catch (error) { authMessage.textContent = error.message; }
});
$('#invite-open').addEventListener('click', () => {
  if (!selectedProfile) return;
  if (!account) { $('#detail-dialog').close(); setAuthMode('register'); authDialog.showModal(); return; }
  $('#invite-to').textContent = `À ${selectedProfile.name} · ${selectedProfile.city}${selectedProfile.area?' · '+selectedProfile.area:''}`;
  const dateInput = $('#invite-form [name="date"]'); dateInput.min = new Date().toISOString().slice(0,10);
  $('#detail-dialog').close(); $('#invite-dialog').showModal();
});
$('#invite-form').addEventListener('submit', async event => {
  event.preventDefault(); if (!selectedProfile) return;
  const data = new FormData(event.currentTarget);
  try {
    await api('/api/invitations', {method:'POST',body:JSON.stringify({to_id:selectedProfile.id,date:data.get('date'),time:data.get('time'),message:data.get('message')})});
    $('#invite-dialog').close(); event.currentTarget.reset(); await refreshInvitations(); $('#inbox-dialog').showModal();
  } catch (error) { $('#invite-message').textContent = error.message; }
});
$('#inbox-button').addEventListener('click', async () => { await refreshInvitations(); $('#inbox-dialog').showModal(); });
filter.addEventListener('change', renderProfiles);
$('#enter-button').addEventListener('click', () => { ageScreen.classList.add('hidden'); sessionStorage.setItem('bonsoir-age-ok','yes'); });
if (sessionStorage.getItem('bonsoir-age-ok') === 'yes') ageScreen.classList.add('hidden');
$('#leave-button').addEventListener('click', () => { $('.age-card').innerHTML = '<span class="age-mark">18+</span><h1>Tu peux fermer<br>cette page.</h1><p>Merci d’avoir vérifié.</p>'; });
document.querySelectorAll('.dialog-close').forEach(button => button.addEventListener('click', () => button.closest('dialog').close()));
$('#chat-form').addEventListener('submit', event => { event.preventDefault(); $('#chat-input').value = ''; $('#chat-input').placeholder = 'La messagerie n’est pas encore disponible.'; });

async function renderAdmin() {
  try {
    const data = await api('/api/admin/members');
    $('#admin-list').innerHTML = data.members.map(member => `<article class="admin-row"><div><b>${escapeHTML(member.name)}, ${member.age} ans</b><small>${escapeHTML(member.city)} · ${escapeHTML(member.area)} · ${member.blocked?'Bloqué':'Actif'}</small></div><div><button class="admin-block" data-id="${member.id}">${member.blocked?'Débloquer':'Bloquer'}</button><button class="admin-delete" data-id="${member.id}">Supprimer</button></div></article>`).join('') || '<p class="empty-state">Aucun compte.</p>';
    $('#admin-list').querySelectorAll('.admin-block').forEach(button => button.addEventListener('click', async () => { await api(`/api/admin/members/${button.dataset.id}/block`,{method:'POST',body:'{}'}); renderAdmin(); refreshProfiles(); }));
    $('#admin-list').querySelectorAll('.admin-delete').forEach(button => button.addEventListener('click', async () => { if (confirm('Supprimer ce compte et ses photos ?')) { await api(`/api/admin/members/${button.dataset.id}`,{method:'DELETE'}); renderAdmin(); refreshProfiles(); } }));
  } catch (error) { $('#admin-list').innerHTML = `<p class="empty-state">${escapeHTML(error.message)}</p>`; }
}
$('#admin-button').addEventListener('click', () => { renderAdmin(); $('#admin-dialog').showModal(); });
document.addEventListener('keydown', event => { if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === 'a' && account?.is_admin) { event.preventDefault(); renderAdmin(); $('#admin-dialog').showModal(); } });
async function start() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  try {
    const data = await api('/api/session'); csrf = data.csrf || ''; setAccount(data.member);
    if (data.member) api('/api/presence',{method:'POST',body:'{}'}).catch(()=>{});
  } catch (error) { grid.innerHTML = `<div class="empty-state">${escapeHTML(error.message)}</div>`; }
  setInterval(() => { if (account) { api('/api/presence',{method:'POST',body:'{}'}).catch(()=>{}); refreshProfiles(); refreshInvitations(); } }, 45000);
}
start();
