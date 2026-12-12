// Minimal reproduction: a vmnet network created with vmnet_network_create stays
// reserved (vmnet_network_create returns 1001 for that subnet) after its owning
// process dies abnormally, until InternetSharing is restarted.
//
// usage: vmnet-leak <gateway> <mask> [vms] [kernel]
//   vms     number of Linux VMs attached to the network (default 0)
//   kernel  Linux kernel image booted by each VM (needed when vms > 0)
import Foundation
import Virtualization
import vmnet

func fail(_ message: String) -> Never {
    print(message)
    fflush(stdout)
    exit(1)
}

let args = CommandLine.arguments
guard args.count >= 3 else {
    FileHandle.standardError.write(Data("usage: vmnet-leak <gateway> <mask> [vms] [kernel]\n".utf8))
    exit(2)
}
let vmCount = args.count > 3 ? Int(args[3]) ?? 0 : 0
if vmCount > 0 && args.count < 5 { fail("a kernel image is required when vms > 0") }

var status: vmnet_return_t = .VMNET_FAILURE
guard let config = vmnet_network_configuration_create(.VMNET_SHARED_MODE, &status) else {
    fail("vmnet_network_configuration_create failed: \(status.rawValue)")
}
vmnet_network_configuration_disable_dhcp(config)
var gateway = in_addr()
inet_pton(AF_INET, args[1], &gateway)
var mask = in_addr()
inet_pton(AF_INET, args[2], &mask)
guard vmnet_network_configuration_set_ipv4_subnet(config, &gateway, &mask) == .VMNET_SUCCESS else {
    fail("vmnet_network_configuration_set_ipv4_subnet refused")
}
guard let network = vmnet_network_create(config, &status), status == .VMNET_SUCCESS else {
    fail("vmnet_network_create failed: \(status.rawValue)")
}
print("network created (pid \(getpid()))")

func makeMachine(kernel: URL) throws -> VZVirtualMachine {
    let configuration = VZVirtualMachineConfiguration()
    configuration.cpuCount = 1
    configuration.memorySize = 256 * 1024 * 1024
    let bootLoader = VZLinuxBootLoader(kernelURL: kernel)
    // No root disk: the kernel panics after bringing up its devices and then
    // waits forever (panic=0), which keeps the network device attached.
    bootLoader.commandLine = "console=hvc0 panic=0"
    configuration.bootLoader = bootLoader
    let nic = VZVirtioNetworkDeviceConfiguration()
    nic.attachment = VZVmnetNetworkDeviceAttachment(network: network)
    configuration.networkDevices = [nic]
    try configuration.validate()
    return VZVirtualMachine(configuration: configuration)
}

var machines: [VZVirtualMachine] = []
if vmCount > 0 {
    let kernel = URL(fileURLWithPath: args[4])
    for index in 0..<vmCount {
        do {
            let machine = try makeMachine(kernel: kernel)
            machines.append(machine)
            machine.start { result in
                switch result {
                case .success: print("vm \(index) started")
                case .failure(let error): print("vm \(index) failed to start: \(error)")
                }
                fflush(stdout)
            }
        } catch {
            fail("vm \(index) configuration invalid: \(error)")
        }
    }
}
print("waiting — kill -9 this process")
fflush(stdout)
withExtendedLifetime((network, machines)) { dispatchMain() }
