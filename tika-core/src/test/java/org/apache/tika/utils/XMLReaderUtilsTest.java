/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.SAXParser;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

import org.apache.tika.parser.ParseContext;
import org.apache.tika.sax.OfflineContentHandler;
import org.apache.tika.sax.ToTextContentHandler;
import org.junit.AfterClass;
import org.junit.Test;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;

/**
 * Class to test that XMLReaderUtils defends against xxe.
 * <p>
 * Different versions and different implementations vary. This is not a fully comprehensive set of tests.
 * <p>
 * Please add more.
 */
public class XMLReaderUtilsTest {

    private static final Locale defaultLocale = Locale.getDefault();
    static {
        //tests on content of Exception msgs require specifying locale.
        Locale.setDefault(Locale.US);
    }
    private static final String EXTERNAL_DTD_SIMPLE_FILE = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"tutorials.dtd\"><foo/>";
    private static final String EXTERNAL_DTD_SIMPLE_URL = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"http://127.234.172.38:7845/bar\"><foo/>";
    private static final String EXTERNAL_ENTITY =  "<!DOCTYPE foo [" + " <!ENTITY bar SYSTEM \"http://127.234.172.38:7845/bar\">" +
            " ]><foo>&bar;</foo>";
    private static final String EXTERNAL_LOCAL_DTD = "<!DOCTYPE foo [" +
            "<!ENTITY % local_dtd SYSTEM \"file:///usr/local/app/schema.dtd\">" +
            "%local_dtd;]><foo/>";

    private static final String[] EXTERNAL_ENTITY_XMLS = new String[]{ EXTERNAL_DTD_SIMPLE_FILE, EXTERNAL_DTD_SIMPLE_URL,
            EXTERNAL_ENTITY, EXTERNAL_LOCAL_DTD };

    private static final String SECRET = "TIKA-XXE-SECRET-CONTENT";

    private static final int DEFAULT_MAX_ENTITY_EXPANSIONS = 20;

    @AfterClass
    public static void tearDown() {
        Locale.setDefault(defaultLocale);
    }

    //make sure that the SAX parser actually defends against external entities
    @Test
    public void testSAX() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                new ParseContext().getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                        new OfflineContentHandler(new ToTextContentHandler()));
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testDOM() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                new ParseContext().getDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testStax() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                XMLInputFactory xmlInputFactory = XMLReaderUtils.getXMLInputFactory();
                XMLEventReader reader = xmlInputFactory.createXMLEventReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
                StringBuilder sb = new StringBuilder();
                while (reader.hasNext()) {
                    sb.append(reader.next());
                }
                if (sb.toString().contains("Exception scanning External")) {
                    fail("tried to read external dtd");
                }
            } catch (XMLStreamException e) {
                fail("StreamException: " + xml + " " + e);
            } catch (NoSuchElementException e) {
                if (e.getMessage() != null) {
                    if (e.getMessage().contains("Connection refused")) {
                        fail("Vulnerable to ssrf via url: " + xml + " " + e);
                    } else if (e.getMessage().contains("No such file")) {
                        fail("Vulnerable to local file read via external entity/dtd: " + xml + " " + e);
                    }
                }
            }
        }
    }

    //CVE-2025-54988/CVE-2025-66516: StAX implementations silently ignore a String returned
    //by an XMLResolver and fall back to fetching the entity themselves.
    @Test
    public void testStaxResolverReturnsEmptyStream() throws Exception {
        XMLInputFactory factory = XMLReaderUtils.getXMLInputFactory();
        Object resolved = factory.getXMLResolver().resolveEntity(null, "file:///etc/passwd", null, null);
        assertTrue("resolver must return an InputStream, but returned: " + resolved,
                resolved instanceof InputStream);
        assertEquals(-1, ((InputStream) resolved).read());
    }

    @Test
    public void testStaxExternalGeneralEntityLocalFile() throws Exception {
        File secret = createTempFile("secret", ".txt", SECRET);
        try {
            String xml = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"" +
                    secret.toURI().toString() + "\">]><foo>&xxe;</foo>";
            assertNoLeak(XMLReaderUtils.getXMLInputFactory(), xml);
            assertNoLeak(new ParseContext().getXMLInputFactory(), xml);
        } finally {
            secret.delete();
        }
    }

    @Test
    public void testStaxExternalDTDLocalFile() throws Exception {
        File dtd = createTempFile("secret", ".dtd", "<!ENTITY leak \"" + SECRET + "\">");
        try {
            String xml = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" +
                    dtd.toURI().toString() + "\"><foo>&leak;</foo>";
            assertNoLeak(XMLReaderUtils.getXMLInputFactory(), xml);
            assertNoLeak(new ParseContext().getXMLInputFactory(), xml);
        } finally {
            dtd.delete();
        }
    }

    @Test
    public void testStaxExternalParameterEntityLocalFile() throws Exception {
        File dtd = createTempFile("secret", ".dtd", "<!ENTITY leak \"" + SECRET + "\">");
        try {
            String xml = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % ext SYSTEM \"" +
                    dtd.toURI().toString() + "\"> %ext;]><foo>&leak;</foo>";
            assertNoLeak(XMLReaderUtils.getXMLInputFactory(), xml);
            assertNoLeak(new ParseContext().getXMLInputFactory(), xml);
        } finally {
            dtd.delete();
        }
    }

    @Test
    public void testStaxNoNetworkAccess() throws Exception {
        final ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        final AtomicBoolean connected = new AtomicBoolean(false);
        Thread acceptor = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!serverSocket.isClosed()) {
                    try {
                        Socket socket = serverSocket.accept();
                        connected.set(true);
                        try {
                            OutputStream os = socket.getOutputStream();
                            os.write("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                            os.flush();
                        } finally {
                            socket.close();
                        }
                    } catch (IOException e) {
                        //server socket closed
                    }
                }
            }
        });
        acceptor.setDaemon(true);
        acceptor.start();
        String url = "http://127.0.0.1:" + serverSocket.getLocalPort() + "/evil.dtd";
        try {
            String[] xmls = new String[]{
                    "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"" + url + "\"><foo/>",
                    "<!DOCTYPE foo [<!ENTITY bar SYSTEM \"" + url + "\">]><foo>&bar;</foo>",
                    "<!DOCTYPE foo [<!ENTITY % ext SYSTEM \"" + url + "\"> %ext;]><foo/>"
            };
            for (String xml : xmls) {
                readAll(XMLReaderUtils.getXMLInputFactory(), xml);
                readAll(new ParseContext().getXMLInputFactory(), xml);
            }
        } finally {
            serverSocket.close();
            acceptor.join(5000);
        }
        assertFalse("StAX parser connected to " + url, connected.get());
    }

    //CVE-2018-11761: XMLReaderUtils must cap entity expansions itself rather than rely on the
    //parser's own, far higher default (64000 in the JDK) or on no limit at all.
    @Test(timeout = 30000)
    public void testSAXEntityExpansionLimit() throws Exception {
        //3 levels = 111 expansions (within the JDK default), 10 levels = classic billion laughs
        for (int levels : new int[]{3, 10}) {
            String xml = entityExpansionXML(levels);
            assertSAXRejects(XMLReaderUtils.getSAXParser(), xml);
            assertSAXRejects(new ParseContext().getSAXParser(), xml);
        }
    }

    @Test(timeout = 30000)
    public void testXMLReaderEntityExpansionLimit() throws Exception {
        for (int levels : new int[]{3, 10}) {
            String xml = entityExpansionXML(levels);
            assertXMLReaderRejects(XMLReaderUtils.getXMLReader(), xml);
            assertXMLReaderRejects(new ParseContext().getXMLReader(), xml);
        }
    }

    @Test(timeout = 30000)
    public void testDOMEntityExpansionLimit() throws Exception {
        for (int levels : new int[]{3, 10}) {
            String xml = entityExpansionXML(levels);
            assertDOMRejects(XMLReaderUtils.getDocumentBuilder(), xml);
            assertDOMRejects(new ParseContext().getDocumentBuilder(), xml);
        }
    }

    @Test(timeout = 30000)
    public void testStaxEntityExpansionLimit() throws Exception {
        String xml = entityExpansionXML(10);
        String text = readAll(XMLReaderUtils.getXMLInputFactory(), xml);
        assertTrue("StAX parser expanded entities: " + text.length() + " chars", text.length() < 1000);
        text = readAll(new ParseContext().getXMLInputFactory(), xml);
        assertTrue("StAX parser expanded entities: " + text.length() + " chars", text.length() < 1000);
    }

    @Test
    public void testEntityExpansionBelowLimit() throws Exception {
        //1 + 10 expansions stays within the default limit and must still be parsed
        String xml = entityExpansionXML(2);
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            expected.append("lol");
        }

        ToTextContentHandler handler = new ToTextContentHandler();
        XMLReaderUtils.getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                new OfflineContentHandler(handler));
        assertEquals(expected.toString(), handler.toString());

        Document doc = XMLReaderUtils.getDocumentBuilder().parse(
                new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        assertEquals("kaboom", doc.getDocumentElement().getNodeName());
    }

    @Test(timeout = 30000)
    public void testSetMaxEntityExpansions() throws Exception {
        String xml = entityExpansionXML(3);
        XMLReaderUtils.setMaxEntityExpansions(1000);
        try {
            ToTextContentHandler handler = new ToTextContentHandler();
            XMLReaderUtils.getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                    new OfflineContentHandler(handler));
            assertEquals(300, handler.toString().length());
            XMLReaderUtils.getDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        } finally {
            XMLReaderUtils.setMaxEntityExpansions(DEFAULT_MAX_ENTITY_EXPANSIONS);
        }
        assertSAXRejects(XMLReaderUtils.getSAXParser(), xml);
        assertDOMRejects(XMLReaderUtils.getDocumentBuilder(), xml);
    }

    /**
     * Builds a document whose single entity reference triggers 1 + 10 + ... + 10^(levels-1)
     * entity expansions ("billion laughs" for large values of levels).
     */
    private static String entityExpansionXML(int levels) {
        StringBuilder sb = new StringBuilder("<?xml version=\"1.0\"?><!DOCTYPE kaboom [");
        sb.append("<!ENTITY e0 \"lol\">");
        for (int i = 1; i < levels; i++) {
            sb.append("<!ENTITY e").append(i).append(" \"");
            for (int j = 0; j < 10; j++) {
                sb.append("&e").append(i - 1).append(';');
            }
            sb.append("\">");
        }
        sb.append("]><kaboom>&e").append(levels - 1).append(";</kaboom>");
        return sb.toString();
    }

    private static void assertSAXRejects(SAXParser parser, String xml) throws Exception {
        try {
            parser.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                    new OfflineContentHandler(new ToTextContentHandler()));
            fail("SAX parser did not limit entity expansion");
        } catch (SAXException e) {
            //expected
        }
    }

    private static void assertXMLReaderRejects(XMLReader reader, String xml) throws Exception {
        reader.setContentHandler(new OfflineContentHandler(new ToTextContentHandler()));
        try {
            reader.parse(new InputSource(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))));
            fail("XMLReader did not limit entity expansion");
        } catch (SAXException e) {
            //expected
        }
    }

    private static void assertDOMRejects(DocumentBuilder builder, String xml) throws Exception {
        try {
            builder.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            fail("DOM parser did not limit entity expansion");
        } catch (SAXException e) {
            //expected
        }
    }

    private static File createTempFile(String prefix, String suffix, String content) throws IOException {
        File f = File.createTempFile(prefix, suffix);
        Files.write(f.toPath(), content.getBytes(StandardCharsets.UTF_8));
        return f;
    }

    private static void assertNoLeak(XMLInputFactory factory, String xml) throws Exception {
        String text = readAll(factory, xml);
        assertFalse("StAX parser expanded external content: " + xml, text.contains(SECRET));
    }

    /**
     * Reads all text from the document. Parse exceptions are expected (e.g. undeclared entities
     * when DTD support is off) and only end the read; the text collected so far is returned.
     */
    private static String readAll(XMLInputFactory factory, String xml) throws Exception {
        StringBuilder sb = new StringBuilder();
        try {
            XMLStreamReader reader = factory.createXMLStreamReader(
                    new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA ||
                        event == XMLStreamConstants.SPACE || event == XMLStreamConstants.ENTITY_REFERENCE) {
                    sb.append(reader.getText());
                }
            }
        } catch (XMLStreamException e) {
            //expected for blocked/undeclared entities
        } catch (RuntimeException e) {
            //expected for blocked/undeclared entities
        }
        return sb.toString();
    }
}
