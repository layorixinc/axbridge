import type { BindingAssignment } from '../bridge/model';
import type { EnrollmentRequest, EnrollmentResult } from '../wire/contracts';

/** HTTPS client port. Never follow credential-bearing redirects to another origin. */
export interface EnrollmentClient {
  /** Host chooses the bridge/connector from a one-use token; no actor or local URL is submitted. */
  redeem(hostOrigin: string, request: EnrollmentRequest, signal: AbortSignal): Promise<EnrollmentResult>;
  /** Re-authenticate after restart; saved assignment/readiness must not be blindly reused. */
  assignment(hostOrigin: string, credential: string, signal: AbortSignal): Promise<BindingAssignment>;
}
