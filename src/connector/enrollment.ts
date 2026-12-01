import type { EnrollmentRequest, EnrollmentResult } from '../wire/contracts';

/** Scoped HTTPS enrollment port. Credentials never follow cross-origin redirects. */
export interface EnrollmentClient {
  /** Host chooses the bridge/connector from a one-use token; no actor or local URL is submitted. */
  redeem(hostOrigin: string, request: EnrollmentRequest, signal: AbortSignal): Promise<EnrollmentResult>;
}
