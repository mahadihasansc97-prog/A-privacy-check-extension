import { applyTheme, loadLocale, translateDocument } from '../shared/i18n.js';
import { sendMessage } from '../shared/utils.js';

let step = 1;
let selectedLang = 'en';

function renderStep() {
  for (let i = 1; i <= 3; i++) {
    document.getElementById(`step${i}`).classList.toggle('hidden', i !== step);
  }
  const dots = document.querySelectorAll('#stepDots .dot');
  dots.forEach((d, idx) => d.classList.toggle('active', idx < step));

  document.getElementById('prevBtn').classList.toggle('hidden', step === 1);
  document.getElementById('nextBtn').classList.toggle('hidden', step === 3);
  document.getElementById('finishBtn').classList.toggle('hidden', step !== 3);
}

async function setLanguage(lang) {
  selectedLang = lang === 'bn' ? 'bn' : 'en';
  document.getElementById('obLangBn').setAttribute('aria-pressed', String(selectedLang === 'bn'));
  document.getElementById('obLangEn').setAttribute('aria-pressed', String(selectedLang === 'en'));
  const radio = document.querySelector(`input[name="obLang"][value="${selectedLang}"]`);
  if (radio) radio.checked = true;
  await loadLocale(selectedLang);
  translateDocument();
}

async function init() {
  const res = await sendMessage({ type: 'PG_GET_SETTINGS' });
  const settings = res.settings || {};
  applyTheme(settings.theme || 'system');
  await setLanguage(settings.language || 'en');
  renderStep();

  document.getElementById('obLangBn').addEventListener('click', () => setLanguage('bn'));
  document.getElementById('obLangEn').addEventListener('click', () => setLanguage('en'));
  document.querySelectorAll('input[name="obLang"]').forEach((el) => {
    el.addEventListener('change', (e) => setLanguage(e.target.value));
  });

  document.getElementById('nextBtn').addEventListener('click', () => {
    if (step < 3) {
      step++;
      renderStep();
    }
  });
  document.getElementById('prevBtn').addEventListener('click', () => {
    if (step > 1) {
      step--;
      renderStep();
    }
  });

  document.getElementById('finishBtn').addEventListener('click', async () => {
    const mode = document.querySelector('input[name="obMode"]:checked')?.value || 'simple';
    const preset = document.querySelector('input[name="obPreset"]:checked')?.value || 'balanced';

    const presetPatch =
      preset === 'strict'
        ? {
            autoCleanRed: 'onTabClose',
            downloadProtection: true,
            blockKnownTrackers: true,
            phishingProtection: true,
            cookieBannerHelper: true,
          }
        : preset === 'minimal'
        ? {
            autoCleanRed: 'off',
            downloadProtection: false,
            blockKnownTrackers: false,
            phishingProtection: false,
            cookieBannerHelper: false,
          }
        : {
            autoCleanRed: 'off',
            downloadProtection: true,
            blockKnownTrackers: false,
            phishingProtection: true,
            cookieBannerHelper: false,
          };

    await sendMessage({
      type: 'PG_UPDATE_SETTINGS',
      patch: {
        language: selectedLang,
        mode,
        onboardingDone: true,
        ...presetPatch,
      },
    });

    window.location.href = chrome.runtime.getURL('src/ui/dashboard/dashboard.html');
  });
}

init();
