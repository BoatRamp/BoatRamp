// `@boatramp/sdk/email` — submit a finished message through one of the project's SMTP profiles
// (`boatramp:handlers/email-sender`). The guest renders its own text/HTML (boatramp does no
// templating); the host delivers it through an operator-configured profile whose credentials the
// guest never sees. `send` returns once the message is ACCEPTED for delivery (spooled).
//
//   import * as email from "@boatramp/sdk/email";
//   email.send({ to: ["ada@example.com"], subject: "Shipped", text: "It is on its way." });

import { send as hostSend } from "boatramp:handlers/email-sender";
import { CapabilityError, rethrowHost } from "./error.js";

/**
 * Why a send was refused — the host's `email-error`, every case kept: `access-denied`,
 * `unknown-profile`, `invalid-message` (no recipient/subject/body, or a `from` the profile
 * forbids), `spool-failed`, `other`.
 */
export type EmailErrorKind = "access-denied" | "unknown-profile" | "invalid-message" | "spool-failed" | "other";

/** A refused send. */
export class EmailError extends CapabilityError<EmailErrorKind> {
  constructor(kind: EmailErrorKind, detail = "", context?: string) {
    super("email", kind, detail, context);
    this.name = "EmailError";
  }
}

/** One outbound message (at least one recipient, a subject, and a text and/or HTML body). */
export interface Email {
  /** The SMTP profile (default `default`). */
  profile?: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  /** The `From` address (default: the profile's; it must be one the profile permits). */
  from?: string;
  replyTo?: string;
  subject: string;
  /** The `text/plain` body. */
  text?: string;
  /** The `text/html` body. */
  html?: string;
  /** Use the durable (persisted, retried) spool (default: the profile's choice). */
  durable?: boolean;
}

/** Submit `message`; returns once it is accepted for delivery. */
export function send(message: Email): void {
  try {
    hostSend({
      profile: message.profile,
      to: [...message.to],
      cc: [...(message.cc ?? [])],
      bcc: [...(message.bcc ?? [])],
      from: message.from,
      replyTo: message.replyTo,
      subject: message.subject,
      text: message.text,
      html: message.html,
      durable: message.durable,
    });
  } catch (e) {
    rethrowHost(e, (kind, detail) => new EmailError(kind as EmailErrorKind, detail, "send"), "other");
  }
}
