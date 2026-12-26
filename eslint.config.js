const js = require('@eslint/js');
const globals = require('globals');

module.exports = [
  {
    ignores: [
      'node_modules/**',
      'backend/node_modules/**',
      'coverage/**',
      'playwright-report/**',
      'test-results/**',
      'assets/**',
      '.github/**'
    ]
  },
  js.configs.recommended,
  {
    files: [
      'backend/**/*.js',
      'cli/**/*.js',
      'tests/**/*.js',
      'e2e/**/*.js',
      'scripts/**/*.js',
      '*.js'
    ],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'commonjs',
      globals: {
        ...globals.node
      }
    },
    rules: {
      'no-unused-vars': ['error', {
        argsIgnorePattern: '^(next|_)',
        varsIgnorePattern: '^_',
        caughtErrors: 'none'
      }],
      'no-console': 'off',
      eqeqeq: ['error', 'smart'],
      'no-var': 'error',
      'prefer-const': 'error'
    }
  },
  {
    files: ['frontend/public/**/*.js'],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'script',
      globals: {
        ...globals.browser,
        ZeroCrypto: 'readonly'
      }
    },
    rules: {
      'no-unused-vars': ['error', {
        argsIgnorePattern: '^(next|_)',
        varsIgnorePattern: '^(ZeroCrypto|_)',
        caughtErrors: 'none'
      }],
      'no-console': 'off',
      eqeqeq: ['error', 'smart'],
      'no-var': 'error',
      'prefer-const': 'error'
    }
  },
  {
    // crypto.js is the file that declares the ZeroCrypto global consumed by app.js
    files: ['frontend/public/crypto.js'],
    languageOptions: {
      globals: {
        ZeroCrypto: 'off'
      }
    }
  }
];
