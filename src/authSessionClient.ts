/**
 * In-Memory Session Authentication Manager for /ai/* and /ai/live WebSocket routes.
 * Token is held strictly in JavaScript memory (never written to localStorage or sessionStorage).
 */

export interface GaiaAuthState {
  authenticated: boolean;
  subject: string | null;
  authMethod: 'PASSCODE' | 'GOOGLE_OAUTH' | 'OPERATOR_PREVIEW' | null;
  expiresAt: number | null;
  passcodeRequired: boolean;
  lastError: string | null;
}

class GaiaAuthSessionManager {
  private token: string | null = null;
  private state: GaiaAuthState = {
    authenticated: false,
    subject: null,
    authMethod: null,
    expiresAt: null,
    passcodeRequired: false,
    lastError: null,
  };

  private emit(): void {
    if (typeof window !== 'undefined') {
      (window as unknown as Record<string, unknown>).__gaiaAuthState = { ...this.state };
      window.dispatchEvent(new CustomEvent('gaia-auth-session-changed', { detail: { ...this.state } }));
    }
  }

  public getToken(): string | null {
    if (this.state.expiresAt && Date.now() >= this.state.expiresAt) {
      this.signOut('Session expired');
      return null;
    }
    return this.token;
  }

  public getState(): GaiaAuthState {
    return { ...this.state };
  }

  public getAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
    const tok = this.getToken();
    return tok ? { ...extra, Authorization: `Bearer ${tok}` } : { ...extra };
  }

  public async refreshStatus(): Promise<GaiaAuthState> {
    try {
      const res = await fetch('/v1/auth/status', {
        headers: this.getAuthHeaders(),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        authenticated?: boolean;
        subject?: string | null;
        authMethod?: GaiaAuthState['authMethod'];
        expiresAt?: number | null;
        passcodeRequired?: boolean;
      };
      this.state = {
        authenticated: Boolean(data.authenticated && this.token),
        subject: data.authenticated ? data.subject || this.state.subject : null,
        authMethod: data.authenticated ? data.authMethod || this.state.authMethod : null,
        expiresAt: data.authenticated ? data.expiresAt ?? this.state.expiresAt : null,
        passcodeRequired: Boolean(data.passcodeRequired),
        lastError: null,
      };
    } catch (err) {
      this.state.lastError = err instanceof Error ? err.message : 'Unable to check auth status';
    }
    this.emit();
    return this.getState();
  }

  public async authenticateOperatorPreview(operatorName = 'operator@gaia', passcode = ''): Promise<GaiaAuthState> {
    const body = passcode
      ? { mode: 'passcode', passcode, operatorName }
      : { mode: 'passcode', confirmOperatorClaim: true, operatorName };
    const res = await fetch('/v1/auth/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = (await res.json()) as {
      ok?: boolean;
      token?: string;
      subject?: string;
      authMethod?: GaiaAuthState['authMethod'];
      expiresAt?: number;
      error?: string;
    };
    if (!res.ok || !data.ok || !data.token) {
      this.state.lastError = data.error || `Sign-in rejected (HTTP ${res.status})`;
      this.emit();
      throw new Error(this.state.lastError);
    }
    this.token = data.token;
    this.state = {
      ...this.state,
      authenticated: true,
      subject: data.subject || operatorName,
      authMethod: data.authMethod || 'OPERATOR_PREVIEW',
      expiresAt: data.expiresAt || Date.now() + 12 * 3600 * 1000,
      lastError: null,
    };
    this.emit();
    return this.getState();
  }

  public async authenticateWithGoogleToken(accessToken: string): Promise<GaiaAuthState> {
    const res = await fetch('/v1/auth/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'google_oauth', accessToken }),
    });
    const data = (await res.json()) as {
      ok?: boolean;
      token?: string;
      subject?: string;
      authMethod?: GaiaAuthState['authMethod'];
      expiresAt?: number;
      error?: string;
    };
    if (!res.ok || !data.ok || !data.token) {
      this.state.lastError = data.error || `Google OAuth session failed (HTTP ${res.status})`;
      this.emit();
      throw new Error(this.state.lastError);
    }
    this.token = data.token;
    this.state = {
      ...this.state,
      authenticated: true,
      subject: data.subject || 'Google User',
      authMethod: 'GOOGLE_OAUTH',
      expiresAt: data.expiresAt || Date.now() + 12 * 3600 * 1000,
      lastError: null,
    };
    this.emit();
    return this.getState();
  }

  public signOut(reason: string | null = null): void {
    this.token = null;
    this.state = {
      ...this.state,
      authenticated: false,
      subject: null,
      authMethod: null,
      expiresAt: null,
      lastError: reason,
    };
    this.emit();
  }
}

export const gaiaAuthSession = new GaiaAuthSessionManager();

if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).__gaiaAuthSession = gaiaAuthSession;
  void gaiaAuthSession.refreshStatus();
}
