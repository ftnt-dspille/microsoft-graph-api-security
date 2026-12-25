// Page helpers for the evidence chapter: the parts no docubot driver method covers yet.
import type { Page } from '@playwright/test';

/** Do `fn` with the record view's zero-size value inputs marked hidden: they paint nothing, and the picture check reads them as
 * text without contrast. */
export async function withoutZeroSizeInputs(page: Page, fn: () => Promise<void>): Promise<void> {
  await page.evaluate(() => document.querySelectorAll<HTMLInputElement>('input[type="text"]:not([aria-hidden])').forEach((el) => {
    const r = el.getBoundingClientRect();
    if (!r.width && !r.height) { el.setAttribute('aria-hidden', 'true'); el.dataset.evidenceZero = '1'; }
  }));
  try { await fn(); } finally {
    await page.evaluate(() => document.querySelectorAll('input[data-evidence-zero]').forEach((el) => { el.removeAttribute('aria-hidden'); el.removeAttribute('data-evidence-zero'); })).catch(() => undefined);
  }
}
