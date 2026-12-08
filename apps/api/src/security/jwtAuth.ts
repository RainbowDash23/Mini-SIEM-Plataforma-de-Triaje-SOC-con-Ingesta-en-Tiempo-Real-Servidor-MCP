import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import {
  AuthenticatedUser,
  SocRole,
  SocRoleSchema,
} from '@sentinelops/shared';

const JWT_ISSUER = 'sentinelops-api';
const JWT_AUDIENCE = 'sentinelops-soc';
const STREAM_TICKET_TTL_MS = 60_000;
const DEFAULT_MAX_STREAM_TICKETS = 1_000;

interface StoredUserRecord {
  id: string;
  username: string;
  displayName: string;
  role: SocRole;
  saltHex: string;
  passwordHash: Buffer;
}

interface StreamTicketEntry {
  user: AuthenticatedUser;
  expiresAtMs: number;
}

const hashPassword = (password: string, saltHex: string): Buffer => {
  return crypto.scryptSync(password, saltHex, 32);
};

export class AuthService {
  private readonly jwtSecret: string;
  private readonly expiresInSeconds: number;
  private readonly demoMode: boolean;
  private readonly maxStreamTickets: number;
  private readonly usersByUsername = new Map<string, StoredUserRecord>();
  private readonly usersByRole = new Map<SocRole, StoredUserRecord>();
  private readonly streamTickets = new Map<string, StreamTicketEntry>();

  constructor(params: {
    jwtSecret: string;
    expiresInSeconds: number;
    demoMode: boolean;
    demoPasswords: { analyst: string; lead: string; admin: string };
    maxStreamTickets?: number;
  }) {
    this.jwtSecret = params.jwtSecret;
    this.expiresInSeconds = params.expiresInSeconds;
    this.demoMode = params.demoMode;
    this.maxStreamTickets = Math.max(1, params.maxStreamTickets ?? DEFAULT_MAX_STREAM_TICKETS);

    const initialUsers: Array<{
      id: string;
      username: string;
      displayName: string;
      role: SocRole;
      password: string;
    }> = [
      {
        id: 'usr-analyst-01',
        username: 'analyst',
        displayName: 'Elena Vance (L1 Analyst)',
        role: 'analyst',
        password: params.demoPasswords.analyst,
      },
      {
        id: 'usr-lead-01',
        username: 'lead',
        displayName: 'Marcus Chen (SOC Lead)',
        role: 'lead',
        password: params.demoPasswords.lead,
      },
      {
        id: 'usr-admin-01',
        username: 'admin',
        displayName: 'Aria Kowalski (SecOps Admin)',
        role: 'admin',
        password: params.demoPasswords.admin,
      },
    ];

    for (const user of initialUsers) {
      const saltHex = crypto.randomBytes(16).toString('hex');
      const record: StoredUserRecord = {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        role: user.role,
        saltHex,
        passwordHash: hashPassword(user.password, saltHex),
      };
      this.usersByUsername.set(user.username, record);
      this.usersByRole.set(user.role, record);
    }
  }

  public authenticateCredentials(username: string, password: string): AuthenticatedUser | null {
    const normalized = username.trim().toLowerCase();
    const record = this.usersByUsername.get(normalized);
    if (!record) {
      // Constant-work scrypt execution to mitigate username timing enumeration
      crypto.scryptSync(password, 'sentinelops-dummy-salt', 32);
      return null;
    }

    const candidateHash = hashPassword(password, record.saltHex);
    if (
      candidateHash.length !== record.passwordHash.length ||
      !crypto.timingSafeEqual(candidateHash, record.passwordHash)
    ) {
      return null;
    }

    return this.toPublicUser(record);
  }

  public getDemoUserByRole(role: SocRole): AuthenticatedUser | null {
    if (!this.demoMode) {
      return null;
    }
    const record = this.usersByRole.get(role);
    return record ? this.toPublicUser(record) : null;
  }

  public listDemoProfiles(): AuthenticatedUser[] {
    if (!this.demoMode) {
      return [];
    }
    return Array.from(this.usersByUsername.values()).map((record) => this.toPublicUser(record));
  }

  public issueAccessToken(user: AuthenticatedUser): { accessToken: string; expiresIn: number } {
    const token = jwt.sign(
      {
        sub: user.id,
        username: user.username,
        displayName: user.displayName,
        role: user.role,
      },
      this.jwtSecret,
      {
        algorithm: 'HS256',
        issuer: JWT_ISSUER,
        audience: JWT_AUDIENCE,
        expiresIn: this.expiresInSeconds,
      },
    );

    return { accessToken: token, expiresIn: this.expiresInSeconds };
  }

  public verifyAccessToken(token: string): AuthenticatedUser | null {
    try {
      const payload = jwt.verify(token, this.jwtSecret, {
        algorithms: ['HS256'],
        issuer: JWT_ISSUER,
        audience: JWT_AUDIENCE,
      });

      if (!payload || typeof payload !== 'object') {
        return null;
      }

      const sub = payload['sub'];
      const username = payload['username'];
      const displayName = payload['displayName'];
      const roleParsed = SocRoleSchema.safeParse(payload['role']);
      const iat = payload['iat'];
      const exp = payload['exp'];

      if (
        typeof sub !== 'string' ||
        !sub ||
        typeof username !== 'string' ||
        !username ||
        typeof displayName !== 'string' ||
        !displayName ||
        !roleParsed.success ||
        typeof iat !== 'number' ||
        typeof exp !== 'number' ||
        exp <= iat
      ) {
        return null;
      }

      return {
        id: sub,
        username,
        displayName,
        role: roleParsed.data,
      };
    } catch {
      return null;
    }
  }

  public extractBearerToken(authorizationHeader: string | undefined): string | null {
    if (typeof authorizationHeader !== 'string' || authorizationHeader.length > 8192) {
      return null;
    }
    const match = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(
      authorizationHeader.trim(),
    );
    return match?.[1] ?? null;
  }

  public issueStreamTicket(user: AuthenticatedUser): { ticket: string; expiresInSeconds: number } {
    this.pruneExpiredTickets();
    while (this.streamTickets.size >= this.maxStreamTickets) {
      const oldestTicket = this.streamTickets.keys().next().value;
      if (oldestTicket === undefined) break;
      this.streamTickets.delete(oldestTicket);
    }
    const ticket = crypto.randomBytes(24).toString('base64url');
    this.streamTickets.set(ticket, {
      user,
      expiresAtMs: Date.now() + STREAM_TICKET_TTL_MS,
    });
    return { ticket, expiresInSeconds: STREAM_TICKET_TTL_MS / 1000 };
  }

  public getActiveStreamTicketCount(): number {
    this.pruneExpiredTickets();
    return this.streamTickets.size;
  }

  public consumeStreamTicket(ticket: string | undefined): AuthenticatedUser | null {
    if (!ticket || ticket.length > 128) {
      return null;
    }
    this.pruneExpiredTickets();
    const entry = this.streamTickets.get(ticket);
    if (!entry) {
      return null;
    }
    this.streamTickets.delete(ticket);
    if (entry.expiresAtMs < Date.now()) {
      return null;
    }
    return entry.user;
  }

  private pruneExpiredTickets(): void {
    const now = Date.now();
    for (const [key, value] of this.streamTickets.entries()) {
      if (value.expiresAtMs < now) {
        this.streamTickets.delete(key);
      }
    }
  }

  private toPublicUser(record: StoredUserRecord): AuthenticatedUser {
    return {
      id: record.id,
      username: record.username,
      displayName: record.displayName,
      role: record.role,
    };
  }
}
