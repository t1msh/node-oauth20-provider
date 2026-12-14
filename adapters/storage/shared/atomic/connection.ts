import type { OperationContext } from 'oauth20-provider/storage';
import type { Backend, Change, Outcome } from './contracts.ts';

/** Drivers belong to the host. Closing a store only closes this adapter instance. */
export class Connection {
  private readonly backend: Backend;
  private initialization?: Promise<void>;
  private closed = false;

  constructor(backend: Backend) { this.backend = backend; }

  private check(operation?: OperationContext): void {
    operation?.throwIfAborted();
    if (this.closed) throw new Error('Storage adapter is closed');
  }

  async init(operation?: OperationContext): Promise<void> {
    this.check(operation);
    const attempt = this.initialization ??= this.backend.initialize();
    try { await attempt; }
    catch (error) {
      if (this.initialization === attempt) delete this.initialization;
      throw error;
    }
    this.check(operation);
  }

  async close(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    this.closed = true;
    await this.initialization?.catch(ignoreFailedInitialization);
  }

  async read(keys: string[], operation?: OperationContext): Promise<(string | null)[]> {
    await this.init(operation);
    const values = await this.backend.read(keys);
    this.check(operation);
    return values;
  }

  async commit(change: Change, operation?: OperationContext): Promise<Outcome> {
    await this.init(operation);
    this.check(operation);
    // The driver must report a known outcome. Never retry a failed or disconnected write.
    return this.backend.commit(change, operation);
  }
}

function ignoreFailedInitialization(): void { /* No driver resources are owned by this store. */ }
