using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EppLib.Entities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EppLib.IntegrationTests
{
    /// <summary>
    /// Sessions, domains, contacts, hosts, transfers and poll against the mock registry.
    /// Each test starts from an empty registry.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class LifecycleTest
    {
        private readonly List<Service> services = new List<Service>();

        [TestInitialize]
        public void Setup()
        {
            MockServer.RequireMock();
            MockServer.Reset();
        }

        [TestCleanup]
        public void Cleanup()
        {
            MockServer.Close(services);
        }

        private Service LoggedIn(string clientId = "registrar-a")
        {
            var service = MockServer.LoggedIn(clientId);
            services.Add(service);
            return service;
        }

        [TestMethod]
        public void VerifiesTheServerCertificateAndReadsTheGreeting()
        {
            var service = MockServer.Connect();
            services.Add(service);

            var hello = service.Execute(new Hello());

            StringAssert.Contains(hello.Xml, "<greeting");
        }

        [TestMethod]
        public void RejectsTheServerWhenItsCaIsNotTrusted()
        {
            using (var key = RSA.Create(2048))
            {
                var request = new CertificateRequest("CN=Some other CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

                using (var other = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
                {
                    var otherCa = Path.GetTempFileName();
                    File.WriteAllText(otherCa, other.ExportCertificatePem());

                    try
                    {
                        var transport = MockServer.NewTransport(otherCa);

                        Assert.ThrowsException<AuthenticationException>(() => transport.Connect(SslProtocols.None));
                        // The failed handshake leaves nothing half-open behind.
                        Assert.ThrowsException<EppException>(() => transport.Read());
                    }
                    finally
                    {
                        File.Delete(otherCa);
                    }
                }
            }
        }

        [TestMethod]
        public void CommandsBeforeLoginFailWith2002()
        {
            var service = MockServer.Connect();
            services.Add(service);

            var response = service.Execute(new DomainCheck("early.example"));

            Assert.AreEqual("2002", response.Code, response.Message);
        }

        [TestMethod]
        public void LoginWithAWrongPasswordFailsWith2200()
        {
            var service = MockServer.Connect();
            services.Add(service);

            var response = service.Execute(new Login("registrar-a", "wrong"));

            Assert.AreEqual("2200", response.Code, response.Message);
        }

        [TestMethod]
        public void LogoutEndsTheSessionWith1500()
        {
            var service = LoggedIn();

            var response = service.Execute(new Logout());

            Assert.AreEqual("1500", response.Code, response.Message);
        }

        [TestMethod]
        public void DomainCheckCreateInfoRenewAndDelete()
        {
            var service = LoggedIn();
            MockServer.CreateContact(service, "holder-1");

            var before = service.Execute(new DomainCheck("lifecycle.example"));
            Assert.AreEqual("1000", before.Code, before.Message);
            Assert.IsTrue(before.Results[0].Available);

            var create = new DomainCreate("lifecycle.example", "holder-1") { Period = new DomainPeriod(1, "y"), Password = "Domain-Auth-1" };
            create.DomainContacts.Add(new DomainContact("holder-1", "admin"));
            create.DomainContacts.Add(new DomainContact("holder-1", "tech"));
            var created = service.Execute(create);
            Assert.AreEqual("1000", created.Code, created.Message);
            Assert.AreEqual("lifecycle.example", created.DomainCreateResult.DomainName);

            var after = service.Execute(new DomainCheck("lifecycle.example"));
            Assert.IsFalse(after.Results[0].Available);

            var info = service.Execute(new DomainInfo("lifecycle.example"));
            Assert.AreEqual("1000", info.Code, info.Message);
            Assert.AreEqual("lifecycle.example", info.Domain.Name);
            Assert.AreEqual("holder-1", info.Domain.RegistrantId);
            Assert.AreEqual("registrar-a", info.Domain.ClId);
            Assert.IsFalse(string.IsNullOrEmpty(info.Domain.ExDate), "info carries an expiry date");

            var expiry = DateTime.Parse(info.Domain.ExDate, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
            var renewed = service.Execute(new DomainRenew("lifecycle.example", expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), new DomainPeriod(1, "y")));
            Assert.AreEqual("1000", renewed.Code, renewed.Message);
            Assert.IsTrue(renewed.ExDate > expiry, renewed.ExDate + " is after " + expiry);

            var deleted = service.Execute(new DomainDelete("lifecycle.example"));
            Assert.AreEqual("1000", deleted.Code, deleted.Message);
            Assert.IsTrue(service.Execute(new DomainCheck("lifecycle.example")).Results[0].Available);
        }

        [TestMethod]
        public void CreatingADomainTwiceFailsWith2302()
        {
            var service = LoggedIn();
            MockServer.CreateContact(service, "holder-1");
            Assert.AreEqual("1000", service.Execute(new DomainCreate("twice.example", "holder-1") { Password = "Twice-Auth-1" }).Code);

            var again = service.Execute(new DomainCreate("twice.example", "holder-1") { Password = "Twice-Auth-1" });

            Assert.AreEqual("2302", again.Code, again.Message);
        }

        [TestMethod]
        public void InfoOnAnUnknownDomainFailsWith2303()
        {
            var service = LoggedIn();

            var info = service.Execute(new DomainInfo("missing.example"));

            Assert.AreEqual("2303", info.Code, info.Message);
        }

        [TestMethod]
        public void ATransferIsQueuedForTheSponsorAndCanBeApproved()
        {
            var sponsor = LoggedIn("registrar-a");
            MockServer.CreateContact(sponsor, "holder-1");
            Assert.AreEqual("1000", sponsor.Execute(new DomainCreate("moving.example", "holder-1") { Password = "Move-Auth-1" }).Code);

            var gaining = LoggedIn("registrar-b");
            var requested = gaining.Execute(new DomainTransfer("moving.example") { Password = "Move-Auth-1" });
            Assert.AreEqual("1001", requested.Code, requested.Message);
            Assert.AreEqual("pending", requested.DomainTransferResult.TransferStatus);
            Assert.AreEqual("registrar-b", requested.DomainTransferResult.RequestClientId);
            Assert.AreEqual("registrar-a", requested.DomainTransferResult.ActionClientId);

            var message = sponsor.Execute(new Poll { Type = PollType.Request });
            Assert.AreEqual("1301", message.Code, message.Message);
            Assert.IsTrue(message.Count >= 1, "count " + message.Count);
            Assert.IsFalse(string.IsNullOrEmpty(message.Id), "the message has an id");

            var ack = sponsor.Execute(new Poll { Type = PollType.Acknowledge, MessageId = message.Id });
            Assert.AreEqual("1000", ack.Code, ack.Message);

            var approved = sponsor.Execute(new DomainTransfer("moving.example") { Operation = TransferOperation.Approve });
            Assert.AreEqual("1000", approved.Code, approved.Message);

            var info = gaining.Execute(new DomainInfo("moving.example"));
            Assert.AreEqual("registrar-b", info.Domain.ClId);
        }

        [TestMethod]
        public void AWrongAuthCodeIsRefusedWith2202()
        {
            var sponsor = LoggedIn("registrar-a");
            MockServer.CreateContact(sponsor, "holder-1");
            Assert.AreEqual("1000", sponsor.Execute(new DomainCreate("guarded.example", "holder-1") { Password = "Right-Auth-1" }).Code);

            var gaining = LoggedIn("registrar-b");
            var requested = gaining.Execute(new DomainTransfer("guarded.example") { Password = "Wrong-Auth-1" });

            Assert.AreEqual("2202", requested.Code, requested.Message);
        }

        [TestMethod]
        public void ContactCreateInfoCheckAndDelete()
        {
            var service = LoggedIn();
            MockServer.CreateContact(service, "person-1");

            var info = service.Execute(new ContactInfo("person-1"));
            Assert.AreEqual("1000", info.Code, info.Message);
            Assert.AreEqual("person-1", info.Contact.Id);
            Assert.AreEqual("Test Holder", info.Contact.PostalInfo.m_name);
            Assert.AreEqual("Testville", info.Contact.PostalInfo.m_address.City);
            Assert.AreEqual("holder@example.com", info.Contact.Email);

            var check = service.Execute(new ContactCheck("person-1"));
            Assert.IsFalse(check.Results[0].Available);

            var deleted = service.Execute(new ContactDelete("person-1"));
            Assert.AreEqual("1000", deleted.Code, deleted.Message);
            Assert.IsTrue(service.Execute(new ContactCheck("person-1")).Results[0].Available);
        }

        [TestMethod]
        public void ASubordinateHostWithGlueCanBeCreatedAndRead()
        {
            var service = LoggedIn();
            MockServer.CreateContact(service, "holder-1");
            // Glue belongs to hosts under a domain in this registry (RFC 5732).
            Assert.AreEqual("1000", service.Execute(new DomainCreate("hosts.example", "holder-1") { Password = "Hosts-Auth-1" }).Code);

            var host = new Host("ns1.hosts.example");
            host.Addresses.Add(new HostAddress("192.0.2.53", "v4"));
            host.Addresses.Add(new HostAddress("2001:db8::53", "v6"));
            var created = service.Execute(new HostCreate(host));
            Assert.AreEqual("1000", created.Code, created.Message);

            var info = service.Execute(new HostInfo("ns1.hosts.example"));
            Assert.AreEqual("1000", info.Code, info.Message);
            Assert.AreEqual("ns1.hosts.example", info.Host.HostName);
            Assert.AreEqual(2, info.Host.Addresses.Count);
            Assert.AreEqual("192.0.2.53", info.Host.Addresses[0].IPAddress);
            Assert.AreEqual("v4", info.Host.Addresses[0].IPVersion);
            Assert.AreEqual("2001:db8::53", info.Host.Addresses[1].IPAddress);
            Assert.AreEqual("v6", info.Host.Addresses[1].IPVersion);
        }

        [TestMethod]
        public void GlueOnAnExternalHostIsRefusedWith2306()
        {
            var service = LoggedIn();
            var host = new Host("ns1.elsewhere.example");
            host.Addresses.Add(new HostAddress("192.0.2.1", "v4"));

            var created = service.Execute(new HostCreate(host));

            Assert.AreEqual("2306", created.Code, created.Message);
        }
    }
}
