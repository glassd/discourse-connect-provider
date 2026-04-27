export {
  createDiscourseConnect,
  signPayload,
  verifySignature,
  parsePayload,
  decodeFields,
  buildResponse,
  deriveUsername,
} from "./discourse-connect"

export type {
  DiscourseConnect,
  DiscourseConnectConfig,
  SsoPayload,
  SsoResponseFields,
  SsoSignedResponse,
} from "./discourse-connect"
