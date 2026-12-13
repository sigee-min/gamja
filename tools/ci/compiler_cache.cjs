module.exports = async (core, execFileSync = require('node:child_process').execFileSync, inputs = process.env) => {
  const {PATH, HOME, RUNNER_TEMP, ACTIONS_RUNTIME_TOKEN, ACTIONS_RESULTS_URL} = inputs
  const env = {PATH, HOME, RUNNER_TEMP}
  const bin = execFileSync('python3', ['tools/ci/compiler.py', 'install'], {env, encoding: 'utf8'}).trim()
  core.addPath(require('node:path').dirname(bin))
  if (!ACTIONS_RUNTIME_TOKEN || !ACTIONS_RESULTS_URL) {
    core.exportVariable('RUSTC_WRAPPER', '')
    core.info('Remote compiler cache disabled')
    return
  }
  try {
    execFileSync(bin, ['--start-server'], {stdio: 'ignore', env: {
      ...env, ACTIONS_RUNTIME_TOKEN, ACTIONS_RESULTS_URL, ACTIONS_CACHE_SERVICE_V2: 'true',
      SCCACHE_GHA_ENABLED: 'on', SCCACHE_IDLE_TIMEOUT: '0',
      SCCACHE_GHA_RW_MODE: inputs.CI_CACHE_WRITE === 'true' ? 'READ_WRITE' : 'READ_ONLY'
    }})
  } catch {
    core.exportVariable('RUSTC_WRAPPER', '')
    core.info('Remote compiler cache unavailable')
  }
}
