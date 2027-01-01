import tseslint from 'typescript-eslint';

// Readability rules for the code that ships. Prettier looks after the layout.
export default tseslint.config(
  { ignores: ['**/dist/', '**/.angular/', '**/coverage/'] },
  {
    files: ['{apps,packages}/*/src/**/*.{ts,tsx}'],
    extends: [tseslint.configs.recommended],
    rules: {
      // Paths through one function. Over the limit, split it and name the parts.
      complexity: ['error', 6],
      'max-depth': ['error', 2],
      'max-params': ['error', 5],
      'max-lines-per-function': ['error', { max: 50, skipBlankLines: true, skipComments: true }],
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
    },
  },
  {
    // One describe() holds many tests.
    files: ['{apps,packages}/*/src/**/*.{spec,test}.{ts,tsx}'],
    rules: { 'max-lines-per-function': 'off' },
  },
);
