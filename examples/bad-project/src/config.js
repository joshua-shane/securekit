// Deliberately insecure fixture: debug wired to true in a config file.
module.exports = {
  debug: true,
  verboseErrors: true,
  rawEnv: process.env,
};
