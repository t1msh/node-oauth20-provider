import type { AuthorizationServer } from 'oauth20-provider';

export interface DemoConfiguration {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly sqlitePath?: string;
}

export interface DemoResourceBody {
  readonly message: string;
  readonly clientId: string;
}

export interface DemoClose {
  (): Promise<void>;
}

export interface DemoShutdownParameters {
  readonly authorizationServer: AuthorizationServer;
  readonly stopTransport: DemoClose;
}

export interface RemoveSignalHandlers {
  (): void;
}
