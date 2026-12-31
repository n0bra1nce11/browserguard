/** Drawn on a 24 by 24 grid. An icon only repeats the words beside it. */
const SHAPES = {
  overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  extensions: 'M4 9h4a2.5 2.5 0 1 1 4 0h5v4a2.5 2.5 0 1 1 0 4v3H4z',
  permissions: 'M8 12a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM10.5 13 19 4.5M16 7.5l3 3',
  access: 'M6 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM18 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM6 15.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8.3 7l7.4 4M8.3 17l7.4-4',
  analysis: 'M6 3h8l5 5v13H6zM14 3v5h5',
  findings: 'M5 21V4h12l-2 4 2 4H5',
  history: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3.5 2',
  policies: 'M5 6h14M5 12h14M5 18h9',
  posture: 'M12 3 4.5 6v5.5c0 4.5 3 8 7.5 9.5 4.5-1.5 7.5-5 7.5-9.5V6z',
  reports: 'M5 20V10M12 20V4M19 20v-7',
  'permission-center': 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3',
  settings: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5',
  refresh: 'M19 8a8 8 0 1 0 1 5M20 4v5h-5',
} as const;
export type IconName = keyof typeof SHAPES;
export const Icon = ({ name }: { name: IconName }) => <svg className="icon" aria-hidden="true" viewBox="0 0 24 24" width="20" height="20"><path d={SHAPES[name]} /></svg>;
