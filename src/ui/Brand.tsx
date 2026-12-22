import { useId } from 'react';

export const BRAND_HEX_PATH =
  'M 217.9 114 Q 256 92 294.1 114 L 359.9 152 Q 398 174 398 218 L 398 294 Q 398 338 359.9 360 ' +
  'L 294.1 398 Q 256 420 217.9 398 L 152.1 360 Q 114 338 114 294 L 114 218 Q 114 174 152.1 152 Z';
export const BRAND_CHEVRON_PATH = 'M 208 184 L 288 256 L 208 328';

/**
 * Classic mark (v0.7.2-alpha and earlier), offered as an opt-in launcher icon:
 * blue chevrons and a white slash on black. Same geometry as the classic Android icon.
 */
export function BrandClassicMark({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="brand-mark">
      <rect width="32" height="32" rx="7.5" fill="#000000" />
      <g transform="scale(0.296296)" fill="none" strokeLinecap="round" strokeLinejoin="round">
        <path d="M45 37 L30 54 L45 71" stroke="#277af7" strokeWidth="6.5" />
        <path d="M63 37 L78 54 L63 71" stroke="#277af7" strokeWidth="6.5" />
        <path d="M58.5 31 L49.5 77" stroke="#ffffff" strokeWidth="5.5" />
      </g>
    </svg>
  );
}

/**
 * Glossy hex mark: the same artwork as the Android adaptive icon and the favicon.
 * Gradient ids are per-instance so the mark can appear more than once on a page.
 */
export function BrandMark({ size = 26 }: { size?: number }) {
  const id = 'gd' + useId().replace(/[^a-zA-Z0-9]/g, '');
  const ref = (name: string) => `url(#${id}-${name})`;
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" className="brand-mark">
      <defs>
        <clipPath id={`${id}-tile`}><rect width="32" height="32" rx="7.5" /></clipPath>
        <clipPath id={`${id}-hex`}><path d={BRAND_HEX_PATH} /></clipPath>
        <linearGradient id={`${id}-bg`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#1b2029" />
          <stop offset="1" stopColor="#0a0c10" />
        </linearGradient>
        <linearGradient id={`${id}-gloss`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#ffffff" stopOpacity="0.1" />
          <stop offset="0.55" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
        <linearGradient id={`${id}-body`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#74b4ff" />
          <stop offset="0.46" stopColor="#2f86ff" />
          <stop offset="0.52" stopColor="#1f6ee8" />
          <stop offset="1" stopColor="#0e44ac" />
        </linearGradient>
      </defs>
      <g clipPath={ref('tile')}>
        <rect width="32" height="32" fill={ref('bg')} />
        <rect width="32" height="32" fill={ref('gloss')} />
      </g>
      <g transform="translate(16 16) scale(0.064) translate(-256 -256)">
        <path d={BRAND_HEX_PATH} transform="translate(0 14)" fill="#000000" opacity="0.55" />
        <path d={BRAND_HEX_PATH} fill={ref('body')} stroke="#082a6c" strokeWidth="7" />
        <g clipPath={ref('hex')}>
          <ellipse cx="256" cy="176" rx="126" ry="52" fill="#ffffff" opacity="0.34" />
          <ellipse cx="198" cy="150" rx="54" ry="18" fill="#ffffff" opacity="0.55" />
          <path d="M 300 96 C 210 104 126 168 104 268 C 142 214 206 168 300 152 Z" fill="#ffffff" opacity="0.5" />
          <path
            d="M 100 330 C 160 400 300 420 420 330"
            fill="none"
            stroke="#6fb2ff"
            strokeWidth="16"
            strokeLinecap="round"
            opacity="0.4"
          />
        </g>
        <path
          d={BRAND_CHEVRON_PATH}
          transform="translate(0 7)"
          fill="none"
          stroke="#072a6e"
          strokeWidth="52"
          strokeLinecap="round"
          strokeLinejoin="round"
          opacity="0.65"
        />
        <path
          d={BRAND_CHEVRON_PATH}
          fill="none"
          stroke="#ffffff"
          strokeWidth="50"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
    </svg>
  );
}
