// The room's REST operations: floor, stage, kick. They address a channel, so
// they work from a joined `Voice` and from a program that only moderates.

import type { WavvonClient } from "./client.js";
import { HubError } from "./errors.js";

export interface WhisperTarget {
  type: "user" | "channel" | "role" | (string & {});
  id: string;
}

export interface VoicePins {
  publicKeys: string[];
  canPin: boolean;
}

function check(res: { response: Response; error?: unknown }): void {
  if (!res.response.ok) throw new HubError(res.response.status, JSON.stringify(res.error ?? ""), res.response.headers);
}

export async function raiseHand(client: WavvonClient, channelId: string): Promise<void> {
  check(await client.rest.POST("/channels/{channel_id}/raise-hand", { params: { path: { channel_id: channelId } } }));
}

export async function lowerHand(client: WavvonClient, channelId: string, publicKey: string): Promise<void> {
  check(
    await client.rest.DELETE("/channels/{channel_id}/raise-hand/{pubkey}", {
      params: { path: { channel_id: channelId, pubkey: publicKey } },
    }),
  );
}

export async function raisedHands(client: WavvonClient, channelId: string): Promise<string[]> {
  const res = await client.rest.GET("/channels/{channel_id}/raise-hands", { params: { path: { channel_id: channelId } } });
  check(res);
  // The spec leaves this response untyped: the hub answers [{ pubkey, ... }].
  const rows = (res.data ?? []) as unknown;
  if (!Array.isArray(rows)) throw new HubError(res.response.status, "raise-hands answered without an array");
  return rows.map((r) => (r as { pubkey: string }).pubkey);
}

export async function grantTalk(client: WavvonClient, channelId: string, publicKey: string): Promise<void> {
  check(
    await client.rest.POST("/channels/{channel_id}/talk-grants/{pubkey}", {
      params: { path: { channel_id: channelId, pubkey: publicKey } },
    }),
  );
}

export async function listPins(client: WavvonClient, channelId: string): Promise<VoicePins> {
  const res = await client.rest.GET("/channels/{channel_id}/voice-pins", { params: { path: { channel_id: channelId } } });
  check(res);
  return { publicKeys: res.data?.public_keys ?? [], canPin: res.data?.can_pin ?? false };
}

export async function pin(client: WavvonClient, channelId: string, publicKey: string): Promise<void> {
  check(
    await client.rest.POST("/channels/{channel_id}/voice-pins/{pubkey}", {
      params: { path: { channel_id: channelId, pubkey: publicKey } },
    }),
  );
}

export async function unpin(client: WavvonClient, channelId: string, publicKey: string): Promise<void> {
  check(
    await client.rest.DELETE("/channels/{channel_id}/voice-pins/{pubkey}", {
      params: { path: { channel_id: channelId, pubkey: publicKey } },
    }),
  );
}

export async function kick(client: WavvonClient, channelId: string, publicKey: string): Promise<void> {
  check(
    await client.rest.POST("/channels/{channel_id}/voice-kick/{pubkey}", {
      params: { path: { channel_id: channelId, pubkey: publicKey } },
    }),
  );
}
