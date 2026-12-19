export function BrandMark({ size = 36 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="Anubis jackal mark" className="brand-mark">
      <rect width="64" height="64" rx="14" fill="var(--brand-mark-bg)" />
      <path d="M18 46 L24 20 L32 30 L40 20 L46 46 L39 46 L36 34 L32 40 L28 34 L25 46 Z" fill="var(--brand-mark-fg)" />
      <circle cx="25" cy="38" r="2.3" fill="var(--brand-mark-bg)" />
      <circle cx="39" cy="38" r="2.3" fill="var(--brand-mark-bg)" />
    </svg>
  )
}
