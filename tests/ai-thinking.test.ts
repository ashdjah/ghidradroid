import { describe, expect, it } from 'vitest';
import { estimateTokenEta, formatDuration, splitThinkBlocks } from '../src/core/ai-thinking';

const OPEN = '<' + 'think' + '>';
const CLOSE = '<' + '/' + 'think' + '>';

describe('thinking and timing helpers', () => {
  it('splits explicit think blocks and leaves plain answers untouched', () => {
    expect(splitThinkBlocks('  just an answer  ')).toEqual({ reasoning: '', answer: 'just an answer' });
    expect(splitThinkBlocks(`${OPEN}\nstep one\nstep two\n${CLOSE}\n\n## Answer\n\n- point`)).toEqual({
      reasoning: 'step one\nstep two',
      answer: '## Answer\n\n- point',
    });
    expect(splitThinkBlocks(`before${OPEN}middle${CLOSE}after`)).toEqual({
      reasoning: 'middle',
      answer: 'beforeafter',
    });
    expect(splitThinkBlocks(`${OPEN}multiple${CLOSE}one ${OPEN}two${CLOSE}two`)).toEqual({
      reasoning: 'multiple\n\ntwo',
      answer: 'one two',
    });
  });

  it('handles pre-opened thinking blocks and unclosed reasoning', () => {
    expect(splitThinkBlocks(`Private reasoning only${CLOSE}Visible answer`)).toEqual({
      reasoning: 'Private reasoning only',
      answer: 'Visible answer',
    });
    expect(splitThinkBlocks(`${OPEN}still thinking`)).toEqual({
      reasoning: 'still thinking',
      answer: '',
    });
    expect(splitThinkBlocks(`${CLOSE}answer after pre-open`)).toEqual({
      reasoning: '',
      answer: 'answer after pre-open',
    });
  });

  it('formats durations in Turkish and English', () => {
    expect(formatDuration(0, 'tr')).toBe('0,0 sn');
    expect(formatDuration(2340, 'tr')).toBe('2,3 sn');
    expect(formatDuration(2340, 'en')).toBe('2.3 s');
    expect(formatDuration(12_400, 'tr')).toBe('12 sn');
    expect(formatDuration(12_400, 'en')).toBe('12 s');
    expect(formatDuration(65_000, 'tr')).toBe('1 dk 5 sn');
    expect(formatDuration(65_000, 'en')).toBe('1 min 5 s');
    expect(formatDuration(-50, 'en')).toBe('0.0 s');
    expect(formatDuration(Number.NaN, 'tr')).toBe('0,0 sn');
  });

  it('estimates remaining generation time from token progress only when possible', () => {
    expect(estimateTokenEta(5, 10, 250)).toBe(250);
    expect(estimateTokenEta(0, 10, 250)).toBeNull();
    expect(estimateTokenEta(10, 10, 250)).toBeNull();
    expect(estimateTokenEta(11, 10, 250)).toBeNull();
    expect(estimateTokenEta(5, 10, 0)).toBeNull();
    expect(estimateTokenEta(Number.NaN, 10, 250)).toBeNull();
  });
});
