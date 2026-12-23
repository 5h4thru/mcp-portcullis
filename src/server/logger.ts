import pino, { type Logger } from "pino";

export function createLogger(level?: string): Logger {
  return pino({
    level: level ?? (process.env.NODE_ENV === "test" ? "silent" : "info"),
    redact: {
      paths: [
        "req.headers.authorization",
        "req.headers.cookie",
        "headers.authorization",
        "*.accessToken",
        "*.refreshToken",
        "*.idToken",
        "*.token",
        "*.secret",
        "*.clientSecret",
        "*.signingKey",
        "*.code",
        "*.codeVerifier",
        "*.authHeaderValue",
        "*.rawArgs",
      ],
      censor: "[REDACTED]",
    },
    formatters: {
      level(label) {
        return { severity: label.toUpperCase() };
      },
    },
  });
}
