using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Xml;
using EppLib.Entities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EppLib.IntegrationTests
{
    /// <summary>
    /// Wire faults injected by the mock. A fault profile applies to connections opened after
    /// it is set; malformed_frame corrupts the first response after login.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class FaultsTest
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

            if (MockServer.Configured)
            {
                MockServer.Reset();
            }
        }

        private Service LoggedIn()
        {
            var service = MockServer.LoggedIn();
            services.Add(service);
            return service;
        }

        [TestMethod]
        public void ResponsesWrittenThreeBytesAtATimeAreReassembled()
        {
            MockServer.SetFaults("split_writes: \"3,1ms\"\n");
            var service = LoggedIn();

            var check = service.Execute(new DomainCheck("pieces.example"));

            Assert.AreEqual("1000", check.Code, check.Message);
            Assert.IsTrue(check.Results[0].Available);
        }

        [DataTestMethod]
        // 00 00 00 00: before the fix this was an OverflowException from new byte[-4].
        [DataRow("zero_length", typeof(EppException), "smaller than the 4-byte header")]
        // FF FF FF FF: refused at once instead of allocating as sent.
        [DataRow("length_huge", typeof(EppException), "exceeds the MaxFrameSize")]
        // EOF in the middle of the length header, or of the body; length_overflow
        // promises 100 bytes more than arrive.
        [DataRow("length_overflow", typeof(EppException), "end of the EPP response stream")]
        [DataRow("short_header", typeof(EppException), "end of the EPP response stream")]
        [DataRow("truncate_close", typeof(EppException), "end of the EPP response stream")]
        // A well-framed body that is not XML reaches the response parser.
        [DataRow("invalid_xml", typeof(XmlException), "")]
        public void AMalformedFrameFailsTheCommandPromptly(string kind, Type expected, string message)
        {
            MockServer.SetFaults("malformed_frame: " + kind + "\n");
            var service = LoggedIn();
            var clock = Stopwatch.StartNew();

            var thrown = Catch(() => service.Execute(new DomainCheck("broken.example")));

            Assert.IsNotNull(thrown, "the command succeeded");
            Assert.IsInstanceOfType(thrown, expected, thrown.ToString());
            StringAssert.Contains(thrown.Message, message);
            // Well under the 5 s read timeout MockServer sets.
            Assert.IsTrue(clock.ElapsedMilliseconds < 2000, "took " + clock.ElapsedMilliseconds + " ms");
        }

        [TestMethod]
        public void ALowerMaxFrameSizeAppliesToRealFramesTheGreetingIsRefused()
        {
            var transport = MockServer.NewTransport();
            transport.MaxFrameSize = 64;
            var service = new Service(transport);
            services.Add(service);

            var thrown = Assert.ThrowsException<EppException>(() => service.Connect());

            StringAssert.Contains(thrown.Message, "exceeds the MaxFrameSize of 64 bytes");
        }

        private static Exception Catch(Action action)
        {
            try
            {
                action();
                return null;
            }
            catch (Exception e)
            {
                return e;
            }
        }
    }
}
