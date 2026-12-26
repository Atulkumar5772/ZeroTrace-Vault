const { runComprehensiveTests } = require('./comprehensive_test');
const { runVerification } = require('../test_verification');

async function main() {
  const { passed, total } = await runComprehensiveTests();
  if (passed !== total) {
    process.exitCode = 1;
    return;
  }

  console.log('------------------------------------------------------------');
  console.log('▶ Running end-to-end lifecycle verification (isolated server)');
  console.log('------------------------------------------------------------');
  await runVerification();
}

main().catch((err) => {
  console.error('Unit test runner crashed:', err);
  process.exit(1);
});
