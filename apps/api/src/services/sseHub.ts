import type { ServerResponse } from 'node:http';
import { StreamEvent } from '@sentinelops/shared';

interface SseClient {
  id: string;
  response: ServerResponse;
  heartbeatTimer: NodeJS.Timeout;
  cleanup: () => void;
}

const HEARTBEAT_INTERVAL_MS = 20_000;

export class SseHub {
  private readonly clients = new Map<string, SseClient>();
  private sequence = 0;

  public addClient(
    id: string,
    response: ServerResponse,
    onDisconnect?: () => void,
  ): () => void {
    const remove = (): void => {
      const existing = this.clients.get(id);
      if (!existing) return;
      clearInterval(existing.heartbeatTimer);
      this.clients.delete(id);
      onDisconnect?.();
    };

    const heartbeatTimer = setInterval(() => {
      const event: StreamEvent = {
        type: 'heartbeat',
        timestamp: new Date().toISOString(),
        data: { serverTime: new Date().toISOString() },
      };
      this.writeEvent(response, event, remove);
    }, HEARTBEAT_INTERVAL_MS);

    // Do not prevent Node from exiting cleanly in tests
    heartbeatTimer.unref?.();

    const client: SseClient = {
      id,
      response,
      heartbeatTimer,
      cleanup: remove,
    };

    this.clients.set(id, client);
    return remove;
  }

  public broadcast(event: StreamEvent): void {
    for (const client of this.clients.values()) {
      this.writeEvent(client.response, event, client.cleanup);
    }
  }

  public getClientCount(): number {
    return this.clients.size;
  }

  public closeAll(): void {
    for (const client of Array.from(this.clients.values())) {
      clearInterval(client.heartbeatTimer);
      if (!client.response.writableEnded) {
        client.response.end();
      }
      this.clients.delete(client.id);
    }
  }

  private writeEvent(
    response: ServerResponse,
    event: StreamEvent,
    onFailure: () => void,
  ): void {
    if (response.destroyed || response.writableEnded) {
      onFailure();
      return;
    }
    try {
      this.sequence += 1;
      const chunk = `id: ${this.sequence}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
      response.write(chunk);
    } catch {
      onFailure();
    }
  }
}
