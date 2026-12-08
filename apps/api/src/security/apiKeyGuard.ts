import crypto from 'node:crypto';

export class ApiKeyGuard {
  private readonly expectedDigest: Buffer;

  constructor(expectedSha256Hex: string) {
    if (!/^[a-f0-9]{64}$/i.test(expectedSha256Hex)) {
      throw new Error('Expected SHA-256 hex digest must be 64 hexadecimal characters');
    }
    this.expectedDigest = Buffer.from(expectedSha256Hex, 'hex');
  }

  public verify(providedKey: string | undefined): boolean {
    if (!providedKey || providedKey.length === 0 || providedKey.length > 512) {
      return false;
    }

    const candidateDigest = crypto.createHash('sha256').update(providedKey, 'utf8').digest();
    if (candidateDigest.length !== this.expectedDigest.length) {
      return false;
    }

    return crypto.timingSafeEqual(candidateDigest, this.expectedDigest);
  }

  public getKeyFingerprint(): string {
    return this.expectedDigest.toString('hex').slice(0, 12);
  }
}
