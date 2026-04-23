// Relative imports — should be skipped
import { helper } from './utils';
import config from '../config';

// Type-only import (TypeScript) — still extract, matcher decides relevance
import type { Options } from 'tough-cookie';

// Dynamic require with variable — should be skipped (not a string literal)
const name = 'tough-cookie';
const mod = require(name);

// require() as function argument (bare require, not in variable declarator)
doSomething(require('tough-cookie'));

// Inline require in if condition
if (require('express').Router) {}

// Re-export all
export * from 'lodash';

// Side-effect import (no symbols)
import 'reflect-metadata';

// Multi-line import
import {
  Cookie,
  CookieJar
} from 'tough-cookie';
