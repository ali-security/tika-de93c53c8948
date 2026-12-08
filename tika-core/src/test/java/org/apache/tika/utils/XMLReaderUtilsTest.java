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
