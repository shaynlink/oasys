import GRPCCore

/// Erreurs métier du démon, converties en statuts gRPC explicites.
public enum VmdError: Error, Equatable, CustomStringConvertible {
    case invalidArgument(String)
    case notFound(kind: String, id: String)
    case alreadyExists(kind: String, id: String)
    case failedPrecondition(String)
    case backend(String)
    /// Combinaison OS invité / fonction non prise en charge, ou fonction réservée (affichage).
    case unsupported(String)
    /// Opération invitée bornée dans le temps et non terminée (ex. `sync` avant arrêt).
    case deadlineExceeded(String)

    public var description: String {
        switch self {
        case .invalidArgument(let message): "argument invalide: \(message)"
        case .notFound(let kind, let id): "\(kind) \(id) introuvable"
        case .alreadyExists(let kind, let id): "\(kind) \(id) existe déjà"
        case .failedPrecondition(let message): message
        case .backend(let message): "erreur Containerization: \(message)"
        case .unsupported(let message): "non pris en charge : \(message)"
        case .deadlineExceeded(let message): "délai dépassé : \(message)"
        }
    }

    public var rpcError: RPCError {
        switch self {
        case .invalidArgument: RPCError(code: .invalidArgument, message: description)
        case .notFound: RPCError(code: .notFound, message: description)
        case .alreadyExists: RPCError(code: .alreadyExists, message: description)
        case .failedPrecondition: RPCError(code: .failedPrecondition, message: description)
        case .backend: RPCError(code: .internalError, message: description)
        case .unsupported: RPCError(code: .unimplemented, message: description)
        case .deadlineExceeded: RPCError(code: .deadlineExceeded, message: description)
        }
    }

    /// Convertit n'importe quelle erreur en `RPCError`. Une `RPCError` reçue d'un autre serveur
    /// (vminitd, agent invité) garde son code et son message mais perd ses métadonnées : ce sont les
    /// en-têtes de ce serveur (`:status`, `content-type`…), et un pseudo-en-tête placé dans nos
    /// trailers est une erreur HTTP/2 qui fait fermer toute la connexion par grpc-swift.
    public static func rpc(_ error: any Error) -> RPCError {
        if let rpc = error as? RPCError {
            return RPCError(code: rpc.code, message: rpc.message, cause: rpc.cause)
        }
        if let vmd = error as? VmdError { return vmd.rpcError }
        return VmdError.backend(String(describing: error)).rpcError
    }
}

/// Exécute `body` en convertissant toute erreur en `RPCError`.
public func rpcCall<T: Sendable>(_ body: () async throws -> T) async throws -> T {
    do {
        return try await body()
    } catch {
        throw VmdError.rpc(error)
    }
}
