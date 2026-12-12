import GRPCCore
import Logging

/// Service `pluginregistration.Registration` qui annonce un plugin au kubelet (`plugins_registry`).
///
/// Le kubelet compose ces appels avec grpc-go, qui envoie le chemin du socket encodé en `%2F…`
/// comme `:authority`. Le serveur HTTP/2 de tonic (h2) refuse cette autorité (PROTOCOL_ERROR) ;
/// swift-nio-http2 ne valide que la présence de l'en-tête. L'annonce est statique : elle ne
/// dépend pas de l'état du pilote, qui la sert sur son propre socket.
public struct PluginRegistrationService: Pluginregistration_Registration.SimpleServiceProtocol {
    public let info: Pluginregistration_PluginInfo
    private let logger: Logger

    public init(type: String, name: String, endpoint: String, supportedVersions: [String], logger: Logger) {
        self.info = .with {
            $0.type = type
            $0.name = name
            $0.endpoint = endpoint
            $0.supportedVersions = supportedVersions
        }
        self.logger = logger
    }

    public func getInfo(
        request: Pluginregistration_InfoRequest,
        context: ServerContext
    ) async throws -> Pluginregistration_PluginInfo {
        info
    }

    public func notifyRegistrationStatus(
        request: Pluginregistration_RegistrationStatus,
        context: ServerContext
    ) async throws -> Pluginregistration_RegistrationStatusResponse {
        if request.pluginRegistered {
            logger.info("plugin \(info.name) enregistré auprès du kubelet")
        } else {
            logger.error("le kubelet a refusé l'enregistrement de \(info.name) : \(request.error)")
        }
        return Pluginregistration_RegistrationStatusResponse()
    }
}
