import {
  createPortcullisApp,
  seedDemoServerIfEnabled,
} from "./server/app.js";
import { loadServerConfig } from "./server/config.js";
import { createLogger } from "./server/logger.js";
import { FirestorePortcullisStore } from "./store/firestore.js";
import { InMemoryPortcullisStore } from "./store/memory.js";
import type { PortcullisStore } from "./store/types.js";

async function main(): Promise<void> {
  const logger = createLogger();
  const config = loadServerConfig();

  const store: PortcullisStore =
    config.storage.backend === "memory"
      ? new InMemoryPortcullisStore()
      : new FirestorePortcullisStore({
          projectId: config.storage.gcpProjectId,
          databaseId: config.storage.firestoreDatabaseId,
        });

  await seedDemoServerIfEnabled(config, store);

  const { app } = createPortcullisApp({ config, store, logger });

  const host = process.env.K_SERVICE ? "0.0.0.0" : "127.0.0.1";
  const server = app.listen(config.port, host, () => {
    const displayUrl = process.env.K_SERVICE
      ? config.publicBaseUrl
      : `http://localhost:${config.port}`;
    logger.info({
      action: "portcullis_started",
      url: displayUrl,
      storeBackend: config.storage.backend,
      demoEnabled: config.gateway.enableDemoUpstream,
    });
  });

  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.on(signal, () => {
      logger.info({ action: "portcullis_shutdown", signal });
      server.close(() => process.exit(0));
    });
  }
}

void main();
