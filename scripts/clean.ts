import { rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

// Only generated output owned by this build, never source or user databases.
await rm(fileURLToPath(new URL('../dist/', import.meta.url)), { recursive: true, force: true });
