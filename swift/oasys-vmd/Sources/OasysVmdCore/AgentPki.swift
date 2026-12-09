import Crypto
import Foundation
import SwiftASN1
import X509

/// PKI de l'agent invité joint en TCP (Windows, ADR-012) : une autorité propre au démon,
/// un certificat client pour vmd et un certificat serveur par VM (SAN = IP du pod).
/// Fichiers PEM : `ca.crt`, `ca.key`, `client.crt`, `client.key` dans `directory`.
public struct AgentPki: Sendable {
    public let directory: URL

    public var caCertificatePath: String { directory.appendingPathComponent("ca.crt").path }
    public var clientCertificatePath: String { directory.appendingPathComponent("client.crt").path }
    public var clientKeyPath: String { directory.appendingPathComponent("client.key").path }

    static let validity: TimeInterval = 10 * 365 * 24 * 3600

    /// Charge la PKI de `directory`, ou la crée (autorité + certificat client) au premier usage.
    public static func loadOrCreate(directory: URL) throws -> AgentPki {
        let pki = AgentPki(directory: directory)
        let manager = FileManager.default
        if manager.fileExists(atPath: pki.caCertificatePath), manager.fileExists(atPath: pki.clientKeyPath) {
            return pki
        }
        try manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let caKey = P256.Signing.PrivateKey()
        let caName = try DistinguishedName { CommonName("oasys-vmd agent CA") }
        let now = Date()
        let ca = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: Certificate.PublicKey(caKey.publicKey),
            notValidBefore: now.addingTimeInterval(-300),
            notValidAfter: now.addingTimeInterval(validity),
            issuer: caName,
            subject: caName,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true))
            },
            issuerPrivateKey: Certificate.PrivateKey(caKey)
        )
        try write(ca, key: caKey, certificate: "ca.crt", privateKey: "ca.key", in: directory)
        let (client, clientKey) = try issue(
            commonName: "oasys-vmd", usage: .clientAuth, addresses: [], caKey: caKey, ca: ca)
        try write(client, key: clientKey, certificate: "client.crt", privateKey: "client.key", in: directory)
        return pki
    }

    /// Écrit dans `output` le matériel de l'agent d'une VM : `agent.crt`/`agent.key` (serveur,
    /// SAN = `address`) et `ca.crt` (autorité qui signe le client vmd).
    public func issueAgent(address: String, into output: URL) throws {
        let caKey = try P256.Signing.PrivateKey(
            pemRepresentation: String(contentsOf: directory.appendingPathComponent("ca.key"), encoding: .utf8))
        let ca = try Certificate(
            pemEncoded: String(contentsOf: directory.appendingPathComponent("ca.crt"), encoding: .utf8))
        let (agent, agentKey) = try Self.issue(
            commonName: "oasys-guest-agent", usage: .serverAuth, addresses: [address], caKey: caKey, ca: ca)
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        try Self.write(agent, key: agentKey, certificate: "agent.crt", privateKey: "agent.key", in: output)
        try FileManager.default.copyItem(
            at: directory.appendingPathComponent("ca.crt"), to: output.appendingPathComponent("ca.crt"))
    }

    static func issue(
        commonName: String,
        usage: ExtendedKeyUsage.Usage,
        addresses: [String],
        caKey: P256.Signing.PrivateKey,
        ca: Certificate
    ) throws -> (Certificate, P256.Signing.PrivateKey) {
        let key = P256.Signing.PrivateKey()
        let now = Date()
        let names = try addresses.map { address -> GeneralName in
            let octets = address.split(separator: ".").compactMap { UInt8($0) }
            guard octets.count == 4 else {
                throw VmdError.invalidArgument("adresse IPv4 attendue pour le certificat de l'agent : \(address)")
            }
            return .ipAddress(ASN1OctetString(contentBytes: ArraySlice(octets)))
        }
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: Certificate.PublicKey(key.publicKey),
            notValidBefore: now.addingTimeInterval(-300),
            notValidAfter: now.addingTimeInterval(validity),
            issuer: ca.subject,
            subject: try DistinguishedName { CommonName(commonName) },
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(KeyUsage(digitalSignature: true))
                try ExtendedKeyUsage([usage])
                if !names.isEmpty {
                    SubjectAlternativeNames(names)
                }
            },
            issuerPrivateKey: Certificate.PrivateKey(caKey)
        )
        return (certificate, key)
    }

    static func write(
        _ certificate: Certificate, key: P256.Signing.PrivateKey, certificate certificateName: String,
        privateKey keyName: String, in directory: URL
    ) throws {
        try Data(certificate.serializeAsPEM().pemString.utf8).write(
            to: directory.appendingPathComponent(certificateName), options: .atomic)
        let keyURL = directory.appendingPathComponent(keyName)
        try Data(key.pemRepresentation.utf8).write(to: keyURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)
    }
}
