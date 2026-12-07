import mongoose from "mongoose";
import { getEnvConfig } from "@/infra/config/env";

interface MongooseCache {
  conn: typeof mongoose | null;
  promise: Promise<typeof mongoose> | null;
}

declare global {
  var __looplyAuthMongoose: MongooseCache | undefined;
}

const cache: MongooseCache = globalThis.__looplyAuthMongoose ?? {
  conn: null,
  promise: null,
};
globalThis.__looplyAuthMongoose = cache;

/**
 * Connects to local MongoDB or AWS DocumentDB.
 * DocumentDB compatibility:
 * - Disables retryWrites (DocumentDB does not support retryable writes)
 * - Supports explicit TLS CA bundle via DOCDB_TLS_CA_FILE
 * - Disables automatic index builds in production; indexes are managed via sync-indexes script
 */
export async function connectToDatabase(): Promise<typeof mongoose> {
  if (cache.conn && mongoose.connection.readyState === 1) {
    return cache.conn;
  }

  if (!cache.promise) {
    const config = getEnvConfig();
    const isDocumentDb =
      config.mongodbUri.includes("docdb.amazonaws.com") ||
      Boolean(config.docdbTlsCaFile);

    const options: mongoose.ConnectOptions = {
      retryWrites: false,
      autoIndex: !config.isProduction,
      maxPoolSize: 20,
      minPoolSize: 2,
      serverSelectionTimeoutMS: 5000,
      socketTimeoutMS: 30000,
    };

    if (isDocumentDb && config.docdbTlsCaFile) {
      options.tls = true;
      options.tlsCAFile = config.docdbTlsCaFile;
    }

    cache.promise = mongoose
      .connect(config.mongodbUri, options)
      .then((m) => {
        cache.conn = m;
        return m;
      })
      .catch((err) => {
        cache.promise = null;
        throw err;
      });
  }

  return cache.promise;
}

export async function pingDatabase(): Promise<boolean> {
  try {
    const conn = await connectToDatabase();
    if (!conn.connection.db) return false;
    await conn.connection.db.admin().ping();
    return true;
  } catch {
    return false;
  }
}
