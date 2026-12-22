export type IconName = 'shield' | 'grid' | 'history' | 'database' | 'layers' | 'settings' | 'arrow' | 'plus' | 'upload' | 'file' | 'check' | 'close' | 'search' | 'download' | 'clock' | 'alert' | 'spark' | 'link' | 'chevron' | 'book' | 'logout'
const paths: Record<IconName, string> = {
  shield: 'M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6l-8-3Zm-4 9 3 3 5-6',
  grid: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  history: 'M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l3 2',
  database: 'M20 6c0 2-3.6 3-8 3S4 8 4 6s3.6-3 8-3 8 1 8 3Zm0 0v12c0 2-3.6 3-8 3s-8-1-8-3V6 M4 12c0 2 3.6 3 8 3s8-1 8-3',
  layers: 'm12 3 10 5-10 5L2 8l10-5Zm-10 9 10 5 10-5 M2 16l10 5 10-5',
  settings: 'm9 3-1 3-3 1-2 3 2 2-1 4 3 2 3-1 3 3 3-2 1-3 3-1v-4l-3-2-1-4-4-1-2 1Zm3 6a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
  arrow: 'M4 12h16 m-6-6 6 6-6 6', plus: 'M12 5v14 M5 12h14',
  upload: 'M12 16V3 m-5 5 5-5 5 5 M4 15v5h16v-5',
  file: 'M14 2H5v20h14V7l-5-5Zm0 0v6h5 M8 13h8 M8 17h5',
  check: 'm5 12 4 4L19 6', close: 'm6 6 12 12 M6 18 18 6',
  search: 'M10.5 3a7.5 7.5 0 1 0 0 15 7.5 7.5 0 0 0 0-15 M16 16l5 5',
  download: 'M12 3v13 m-5-5 5 5 5-5 M4 17v4h16v-4',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18 M12 7v5l3 2',
  alert: 'm12 3 10 18H2L12 3Zm0 5v6 M12 17v1',
  spark: 'm12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5L12 3Z',
  link: 'm10 14 4-4 M8 16l-2 2a3 3 0 0 1-4-4l5-5a3 3 0 0 1 4 0 M16 8l2-2a3 3 0 0 1 4 4l-5 5a3 3 0 0 1-4 0',
  chevron: 'm9 5 7 7-7 7', book: 'M12 5C8 2 3 3 3 3v16s5-1 9 2c4-3 9-2 9-2V3s-5-1-9 2Zm0 0v16', logout: 'M9 4H3v16h6 M10 12h11 m-5-5 5 5-5 5',
}
export function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]} /></svg>
}
