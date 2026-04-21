#include "message_handlers/impl/WSGateway.h"

const char* const TAG = "ServerMessageHandlers";

#include "GatewayClient.h"
#include "Logging.h"
#include "serialization/WSGateway.h"

#include <cstdint>

using namespace OpenShock::MessageHandlers::Server;

void _Private::HandlePing(OpenShock::GatewayClient* sender, const OpenShock::Serialization::Gateway::GatewayToHubMessage* root)
{
  auto msg = root->payload_as_Ping();
  if (msg == nullptr) {
    OS_LOGE(TAG, "Payload cannot be parsed as Ping");
    return;
  }

  if (sender == nullptr) {
    OS_LOGE(TAG, "Cannot reply to Ping: sender is null");
    return;
  }

  Serialization::Gateway::SerializePongMessage([sender](tcb::span<const uint8_t> data) { return sender->sendMessageBIN(data); });
}
