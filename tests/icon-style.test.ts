import { describe, expect, it } from 'vitest';
import { normalizeIconStyle } from '../src/core/icon-style';

describe('icon style bridge values', () => {
  it('accepts only the two activity-alias styles', () => {
    expect(normalizeIconStyle('default')).toBe('default');
    expect(normalizeIconStyle('classic')).toBe('classic');
  });

  it('rejects missing or unexpected bridge values', () => {
    expect(normalizeIconStyle(undefined)).toBeNull();
    expect(normalizeIconStyle(null)).toBeNull();
    expect(normalizeIconStyle('')).toBeNull();
    expect(normalizeIconStyle('Default')).toBeNull();
    expect(normalizeIconStyle('classic ')).toBeNull();
    expect(normalizeIconStyle(true)).toBeNull();
  });
});
