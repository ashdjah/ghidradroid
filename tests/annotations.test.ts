import { describe, expect, it } from 'vitest';
import {
  annotationKey, normalizeAnnotation, parseAnnotationMap, serializeAnnotationMap, upsertAnnotation,
  MAX_ANNOTATION_ENTRIES, MAX_ANNOTATION_NOTE, MAX_ANNOTATION_TITLE,
} from '../src/core/annotations';

describe('file annotations', () => {
  it('builds a stable key from file name and size', () => {
    expect(annotationKey('demo.apk', 1234)).toBe('demo.apk:1234');
    expect(annotationKey('demo.apk', 1234)).toBe(annotationKey('demo.apk', 1234));
    expect(annotationKey('demo.apk', 1234)).not.toBe(annotationKey('demo.apk', 1235));
  });

  it('normalizes user input and drops empty annotations', () => {
    expect(normalizeAnnotation('  My\nApp  ', '  first\r\nsecond  ')).toEqual({ title: 'My App', note: 'first\nsecond' });
    expect(normalizeAnnotation('   ', '\n\t')).toBeNull();
    const long = normalizeAnnotation('t'.repeat(MAX_ANNOTATION_TITLE + 50), 'n'.repeat(MAX_ANNOTATION_NOTE + 50));
    expect(long?.title.length).toBe(MAX_ANNOTATION_TITLE);
    expect(long?.note.length).toBe(MAX_ANNOTATION_NOTE);
  });

  it('upserts and removes annotations without mutating the input map', () => {
    const base = {};
    const one = upsertAnnotation(base, 'a.apk:1', 'Title', 'note');
    expect(base).toEqual({});
    expect(one).toEqual({ 'a.apk:1': { title: 'Title', note: 'note' } });
    const two = upsertAnnotation(one, 'b.apk:2', 'B', '');
    expect(Object.keys(two)).toEqual(['a.apk:1', 'b.apk:2']);
    const removed = upsertAnnotation(two, 'a.apk:1', '', '   ');
    expect(removed).toEqual({ 'b.apk:2': { title: 'B', note: '' } });
  });

  it('parses stored JSON defensively', () => {
    expect(parseAnnotationMap(null)).toEqual({});
    expect(parseAnnotationMap('')).toEqual({});
    expect(parseAnnotationMap('not json')).toEqual({});
    expect(parseAnnotationMap('[1,2]')).toEqual({});
    expect(parseAnnotationMap('"str"')).toEqual({});
    expect(parseAnnotationMap(JSON.stringify({
      'a.apk:1': { title: 'A', note: 'n' },
      'bad': 42,
      'empty:0': { title: '  ', note: '' },
      'num:2': { title: 5, note: 'kept note' },
    }))).toEqual({
      'a.apk:1': { title: 'A', note: 'n' },
      'num:2': { title: '', note: 'kept note' },
    });
  });

  it('round-trips through serialization and caps entry count', () => {
    const map: Record<string, { title: string; note: string }> = {};
    for (let i = 0; i < MAX_ANNOTATION_ENTRIES + 20; i++) map[`f${i}.apk:${i}`] = { title: `t${i}`, note: '' };
    const json = serializeAnnotationMap(map);
    const parsed = parseAnnotationMap(json);
    expect(Object.keys(parsed).length).toBe(MAX_ANNOTATION_ENTRIES);
    expect(parsed['f0.apk:0']).toEqual({ title: 't0', note: '' });
    expect(parsed[`f${MAX_ANNOTATION_ENTRIES}.apk:${MAX_ANNOTATION_ENTRIES}`]).toBeUndefined();
  });
});
