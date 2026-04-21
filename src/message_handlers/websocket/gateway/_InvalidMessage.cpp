#include "message_handlers/impl/WSGateway.h"

const char* const TAG = "ServerMessageHandlers";

#include "Logging.h"

using namespace OpenShock::MessageHandlers::Server;

void _Private::HandleInvalidMessage(OpenShock::GatewayClient* sender, const OpenShock::Serialization::Gateway::GatewayToHubMessage* root)
{
  (void)sender;
  if (root == nullptr) {
    OS_LOGE(TAG, "Message cannot be parsed");
    return;
  }

  OS_LOGE(TAG, "Invalid message type: %u", root->payload_type());
}
