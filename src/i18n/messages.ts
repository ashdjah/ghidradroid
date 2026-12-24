/**
 * Merged message catalogs. Each domain module exports matching `tr` and `en`
 * objects; the `en` object is typed against the keys of `tr` so missing or
 * extra translations fail the type check.
 */

import * as app from './messages/app';
import * as analyze from './messages/analyze';
import * as scanui from './messages/scanui';
import * as landing from './messages/landing';
import * as overview from './messages/overview';
import * as sidebar from './messages/sidebar';
import * as code from './messages/code';
import * as hex from './messages/hex';
import * as strings from './messages/strings';
import * as core from './messages/core';
import * as settings from './messages/settings';
import * as report from './messages/report';
import * as compare from './messages/compare';
import * as ai from './messages/ai';

export const messages = {
  tr: {
    ...app.tr, ...analyze.tr, ...scanui.tr, ...landing.tr, ...overview.tr, ...sidebar.tr,
    ...code.tr, ...hex.tr, ...strings.tr, ...core.tr, ...settings.tr, ...report.tr, ...compare.tr, ...ai.tr,
  },
  en: {
    ...app.en, ...analyze.en, ...scanui.en, ...landing.en, ...overview.en, ...sidebar.en,
    ...code.en, ...hex.en, ...strings.en, ...core.en, ...settings.en, ...report.en, ...compare.en, ...ai.en,
  },
};

export type MessageKey = keyof typeof messages.tr;
