using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EppLib.Entities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EppLib.IntegrationTests
{
    /// <summary>
    /// The epp-test mock EPP server (riftcell/epp-mock) that these tests run against.
    /// EppLib.IntegrationTests/mock.sh up starts it and prints the environment read here.
    /// </summary>
    internal static class MockServer
    {
        public const string Password = "secret";

        private static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };

        public static string Host => Environment.GetEnvironmentVariable("EPP_MOCK_HOST");

        public static int Port => int.TryParse(Environment.GetEnvironmentVariable("EPP_MOCK_PORT"), out var port) ? port : 7700;

        private static string AdminUrl => Environment.GetEnvironmentVariable("EPP_MOCK_ADMIN_URL");

        private static string AdminToken => Environment.GetEnvironmentVariable("EPP_MOCK_ADMIN_TOKEN");

        private static string CaFile => Environment.GetEnvironmentVariable("EPP_MOCK_CA_FILE");

        /// <summary>
        /// Marks the test inconclusive (skipped) when no mock is configured, so a plain
        /// dotnet test without Docker stays green.
        /// </summary>
        public static bool Configured => !string.IsNullOrEmpty(Host) && !string.IsNullOrEmpty(AdminUrl) && !string.IsNullOrEmpty(CaFile);

        public static void RequireMock()
        {
            if (!Configured)
            {
                Assert.Inconclusive("Set EPP_MOCK_HOST, EPP_MOCK_ADMIN_URL and EPP_MOCK_CA_FILE: eval \"$(EppLib.IntegrationTests/mock.sh up)\"");
            }
        }

        /// <summary>Empties the registry and clears any fault profile.</summary>
        public static void Reset()
        {
            Admin(HttpMethod.Delete, "/faults", null);
            Admin(HttpMethod.Post, "/reset", null);
        }

        /// <summary>Replaces the fault profile. It applies to connections opened afterwards.</summary>
        public static void SetFaults(string yaml)
        {
            var body = new StringContent(yaml, Encoding.UTF8);
            body.Headers.ContentType = new MediaTypeHeaderValue("application/yaml");
            Admin(HttpMethod.Put, "/faults", body);
        }

        private static void Admin(HttpMethod method, string path, HttpContent body)
        {
            using (var request = new HttpRequestMessage(method, AdminUrl + path) { Content = body })
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", AdminToken);

                using (var response = Http.SendAsync(request).GetAwaiter().GetResult())
                {
                    if (!response.IsSuccessStatusCode)
                    {
                        var text = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                        throw new InvalidOperationException(method + " " + path + ": " + (int)response.StatusCode + " " + text);
                    }
                }
            }
        }

        /// <summary>
        /// A transport that accepts the server only if its certificate chains to the CA
        /// the mock generated at startup, and names the host connected to.
        /// </summary>
        public static TcpTransport NewTransport(string caFile = null)
        {
            var ca = X509Certificate2.CreateFromPem(File.ReadAllText(caFile ?? CaFile));

            return new TcpTransport(Host, Port, null, false, 5000, 5000)
            {
                ConnectTimeout = 5000,
                ServerCertificateValidationCallback = (sender, certificate, chain, errors) => ChainsTo(ca, certificate, errors)
            };
        }

        private static bool ChainsTo(X509Certificate2 ca, X509Certificate certificate, SslPolicyErrors errors)
        {
            // A name mismatch or a missing certificate is never acceptable; an
            // untrusted root is expected, since the root is the mock's own CA.
            if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None || certificate == null)
            {
                return false;
            }

            using (var chain = new X509Chain())
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(ca);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

                return chain.Build(new X509Certificate2(certificate));
            }
        }

        /// <summary>Connects and reads the greeting.</summary>
        public static Service Connect()
        {
            var service = new Service(NewTransport());
            service.Connect();
            return service;
        }

        /// <summary>Connects and logs in, announcing the core object services.</summary>
        public static Service LoggedIn(string clientId = "registrar-a")
        {
            var service = Connect();

            var response = service.Execute(NewLogin(clientId));
            Assert.AreEqual("1000", response.Code, response.Message);

            return service;
        }

        public static Login NewLogin(string clientId)
        {
            var login = new Login(clientId, Password)
            {
                Options = new Options { MVersion = "1.0", MLang = "en" },
                Services = new Services()
            };
            login.Services.ObjURIs.Add("urn:ietf:params:xml:ns:domain-1.0");
            login.Services.ObjURIs.Add("urn:ietf:params:xml:ns:contact-1.0");
            login.Services.ObjURIs.Add("urn:ietf:params:xml:ns:host-1.0");
            login.Services.Extensions = null;
            return login;
        }

        public static void CreateContact(Service service, string id)
        {
            var contact = new Contact(id, "Test Holder", "Example Inc.", "Testville", "1 Test Street", "ON", "M5V 3T1", "CA",
                "holder@example.com", new Telephone { Value = "+1.6135550100" }, null);

            // ContactCreate sends its own Password as authInfo, not contact.Password.
            var response = service.Execute(new ContactCreate(contact) { Password = "Contact-Auth-1" });
            Assert.AreEqual("1000", response.Code, response.Message);
        }

        public static void Close(IList<Service> services)
        {
            foreach (var service in services)
            {
                try
                {
                    service.Disconnect();
                }
                catch (Exception)
                {
                    // A fault test may have left the connection broken already.
                }
            }

            services.Clear();
        }
    }
}
