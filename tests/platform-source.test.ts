import { describe, expect, it } from 'vitest';
import { nativeSource, type AndroidFileBridge } from '../src/core/platform-source';

describe('nativeSource Android bridge', () => {
  it('invokes readChunk with the injected bridge as receiver', async () => {
    const bytes = new Uint8Array(300 * 1024);
    for (let i = 0; i < bytes.length; i++) bytes[i] = i & 0xff;

    const bridge: AndroidFileBridge = {
      readChunk(this: AndroidFileBridge, offset: number, length: number): string {
        // Android WebView throws this exact error when the method is detached
        // from the injected object and `this` is not AndroidBridge.
        if (this !== bridge) {
          throw new Error("Java bridge method can't be invoked on a non-injected object");
        }
        const start = Math.min(bytes.length, Math.max(0, offset));
        const end = Math.min(bytes.length, start + Math.max(0, length));
        if (start >= end) return '';
        return Buffer.from(bytes.subarray(start, end)).toString('base64');
      },
    };

    const source = nativeSource('big.apk', bytes.length, bridge);
    expect(source.read).toBeTypeOf('function');

    const head = await source.read(0, 256 * 1024);
    expect(head.length).toBe(256 * 1024);
    expect(head[0]).toBe(0);
    expect(head[255]).toBe(255);

    const tail = await source.read(256 * 1024, 256 * 1024);
    expect(tail.length).toBe(bytes.length - 256 * 1024);
    expect(tail[0]).toBe(0);

    const middle = await source.read(100, 16);
    expect(Array.from(middle)).toEqual(Array.from(bytes.subarray(100, 116)));
  });

  it('reports bridge errors that start with "!"', async () => {
    const bridge: AndroidFileBridge = { readChunk: () => '!disk gone' };
    const source = nativeSource('x.bin', 10, bridge);
    await expect(source.read(0, 10)).rejects.toThrow('disk gone');
  });
});
