/// Un sélecteur vide correspond à tout ; sinon chaque paire doit être présente à l'identique.
public func labelsMatch(_ labels: [String: String], selector: [String: String]) -> Bool {
    selector.allSatisfy { key, value in labels[key] == value }
}

/// Valide un identifiant de VM, conteneur ou processus fourni par l'appelant.
public func validateIdentifier(_ id: String, kind: String) throws {
    let allowed = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.")
    guard !id.isEmpty, id.count <= 128, id.allSatisfy({ allowed.contains($0) }) else {
        throw VmdError.invalidArgument("\(kind) '\(id)' : 1 à 128 caractères [A-Za-z0-9._-]")
    }
}
