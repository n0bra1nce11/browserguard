import tseslint from 'typescript-eslint';
import hooks from 'eslint-plugin-react-hooks';
export default tseslint.config(
  { ignores: ['dist', 'release', 'target', 'node_modules', 'fuzz', 'coverage'] },
  ...tseslint.configs.strict,
  { files: ['src/**/*.{ts,tsx}'], plugins: { 'react-hooks': hooks }, rules: { ...hooks.configs.recommended.rules } },
  {
    rules: {
      'no-eval': 'error', 'no-implied-eval': 'error', 'no-new-func': 'error', 'no-script-url': 'error',
      'no-restricted-properties': ['error',
        { property: 'dangerouslySetInnerHTML', message: 'Render untrusted text as text.' },
        { property: 'innerHTML', message: 'Render untrusted text as text.' },
        { property: 'outerHTML', message: 'Render untrusted text as text.' },
        { property: 'insertAdjacentHTML', message: 'Render untrusted text as text.' },
        { property: 'setEnabled', message: 'BrowserGuard never changes other extensions.' },
        { property: 'uninstall', message: 'BrowserGuard never changes other extensions.' }],
    },
  },
);
