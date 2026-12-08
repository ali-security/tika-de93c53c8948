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
package org.apache.tika.parser;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.apache.tika.detect.Detector;
import org.apache.tika.exception.TikaException;
import org.apache.tika.extractor.EmbeddedDocumentExtractor;
import org.apache.tika.extractor.ParsingEmbeddedDocumentExtractor;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.sax.BasicContentHandlerFactory;
import org.apache.tika.sax.XHTMLContentHandler;
import org.junit.Test;
import org.xml.sax.ContentHandler;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Tests that the {@link RecursiveParserWrapper} applies zip bomb prevention
 * accumulated across the container document and all of its embedded documents
 * (CVE-2019-10088), and that it does not close the caller's stream (TIKA-2974).
 */
public class RecursiveParserWrapperSecureContentHandlerTest {

    private static final MediaType BOMB_TYPE = MediaType.application("x-tika-test-bomb");

    private static final String SECURE_SAX_EXCEPTION =
            "org.apache.tika.sax.SecureContentHandler$SecureSAXException";

    private static final String CONTAINER = "container";

    private static final String EMBEDDED = "embedded";

    /**
     * A tiny container that produces well over the 1,000,000 character
     * output threshold of the SecureContentHandler.
     */
    @Test(timeout = 60000)
    public void testZipBombInContainer() throws Exception {
        BombParser parser = new BombParser(2000000, 0, 0);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        try {
            wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("zip bomb in the container document should have been detected");
        } catch (SAXException e) {
            assertZipBomb(e);
        }
    }

    /**
     * Each embedded document stays below the 1,000,000 character threshold,
     * so a per-document SecureContentHandler never triggers.  The output of
     * all embedded documents together, however, highly exceeds the input of
     * the container: this must be detected and must not be swallowed into
     * an embedded exception.
     */
    @Test(timeout = 60000)
    public void testZipBombAcrossEmbeddedDocuments() throws Exception {
        BombParser parser = new BombParser(10, 6, 250000);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        try {
            wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("zip bomb across the embedded documents should have been detected");
        } catch (SAXException e) {
            assertZipBomb(e);
        }
        assertTrue("expansion should stop at the threshold, embedded documents parsed: "
                + parser.embeddedParsed, parser.embeddedParsed < 6);
        assertNoEmbeddedException(wrapper.getMetadata());
    }

    /**
     * Same as {@link #testZipBombAcrossEmbeddedDocuments()} but with the
     * real-world wiring: an {@link AutoDetectParser} (which applies its own,
     * per document, SecureContentHandler) and embedded documents handed out
     * through the {@link EmbeddedDocumentExtractor}.
     */
    @Test(timeout = 60000)
    public void testZipBombAcrossEmbeddedDocumentsAutoDetectParser() throws Exception {
        BombParser parser = new BombParser(10, 6, 250000);
        parser.useEmbeddedDocumentExtractor = true;
        Parser autoDetectParser = new AutoDetectParser(new FixedDetector(), parser);
        RecursiveParserWrapper wrapper = new RecursiveParserWrapper(autoDetectParser,
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.IGNORE, -1), true);
        try {
            wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("zip bomb across the embedded documents should have been detected");
        } catch (SAXException | TikaException e) {
            //the CompositeParser of the container wraps the SAXException
            //thrown from within the embedded document into a TikaException
            assertZipBomb(e);
        }
        assertTrue("expansion should stop at the threshold, embedded documents parsed: "
                + parser.embeddedParsed, parser.embeddedParsed < 6);
        assertNoEmbeddedException(wrapper.getMetadata());
    }

    @Test(timeout = 60000)
    public void testZipBombAcrossEmbeddedDocumentsNotCatchingEmbeddedExceptions() throws Exception {
        BombParser parser = new BombParser(10, 6, 250000);
        RecursiveParserWrapper wrapper = newWrapper(parser, false);
        try {
            wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("zip bomb across the embedded documents should have been detected");
        } catch (SAXException e) {
            assertZipBomb(e);
        }
    }

    /**
     * Ordinary output, below the threshold in total, is not affected.
     */
    @Test(timeout = 60000)
    public void testModestOutputNotFlagged() throws Exception {
        BombParser parser = new BombParser(10, 6, 100000);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(7, metadataList.size());
        assertEquals(6, parser.embeddedParsed);
        assertNoEmbeddedException(metadataList);
    }

    /**
     * Content is still routed to the handler of the document it belongs to,
     * also for container content that follows the embedded documents.
     */
    @Test(timeout = 60000)
    public void testContentRoutedToOwnDocument() throws Exception {
        Parser parser = new AbstractParser() {
            private static final long serialVersionUID = 1L;

            public Set<MediaType> getSupportedTypes(ParseContext context) {
                return Collections.singleton(BOMB_TYPE);
            }

            public void parse(InputStream stream, ContentHandler handler,
                              Metadata metadata, ParseContext context)
                    throws IOException, SAXException, TikaException {
                String content = readFully(stream);
                XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
                xhtml.startDocument();
                if (content.startsWith(CONTAINER)) {
                    xhtml.element("p", "before embedded");
                    for (int i = 0; i < 2; i++) {
                        Metadata embeddedMetadata = new Metadata();
                        embeddedMetadata.set(Metadata.RESOURCE_NAME_KEY, "doc" + i);
                        context.get(Parser.class).parse(
                                new ByteArrayInputStream((EMBEDDED + i).getBytes(StandardCharsets.UTF_8)),
                                new DefaultHandler(), embeddedMetadata, context);
                    }
                    xhtml.element("p", "after embedded");
                } else {
                    xhtml.element("p", "content of " + content);
                }
                xhtml.endDocument();
            }
        };
        RecursiveParserWrapper wrapper = new RecursiveParserWrapper(parser,
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.TEXT, -1), true);
        wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());

        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(3, metadataList.size());
        String containerContent = metadataList.get(0).get(RecursiveParserWrapper.TIKA_CONTENT);
        assertTrue(containerContent, containerContent.contains("before embedded"));
        assertTrue(containerContent, containerContent.contains("after embedded"));
        assertFalse(containerContent, containerContent.contains("content of"));
        for (int i = 1; i < metadataList.size(); i++) {
            String embeddedContent = metadataList.get(i).get(RecursiveParserWrapper.TIKA_CONTENT);
            assertTrue(embeddedContent, embeddedContent.contains("content of " + EMBEDDED));
            assertFalse(embeddedContent, embeddedContent.contains("before embedded"));
            assertFalse(embeddedContent, embeddedContent.contains("after embedded"));
        }
        assertEquals("doc0", metadataList.get(1).get(Metadata.RESOURCE_NAME_KEY));
        assertTrue(metadataList.get(1).get(RecursiveParserWrapper.TIKA_CONTENT).contains("content of embedded0"));
        assertTrue(metadataList.get(2).get(RecursiveParserWrapper.TIKA_CONTENT).contains("content of embedded1"));
    }

    /**
     * Exceptions in embedded documents that are not zip bombs are still
     * recorded in the metadata when catching embedded exceptions.
     */
    @Test(timeout = 60000)
    public void testOtherEmbeddedSAXExceptionsStillRecorded() throws Exception {
        BombParser parser = new BombParser(10, 2, 10);
        parser.embeddedException = new SAXException("not a zip bomb");
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(containerStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(3, metadataList.size());
        assertNull(metadataList.get(0).get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        for (int i = 1; i < metadataList.size(); i++) {
            String trace = metadataList.get(i).get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
            assertTrue(trace, trace != null && trace.contains("not a zip bomb"));
        }
    }

    @Test(timeout = 60000)
    public void testStreamNotClosed() throws Exception {
        //TIKA-2974
        BombParser parser = new BombParser(10, 3, 10);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        CloseCountingInputStream stream = new CloseCountingInputStream(containerStream());
        try {
            wrapper.parse(stream, new DefaultHandler(), new Metadata(), new ParseContext());
            assertEquals(0, stream.counter);
        } finally {
            stream.close();
        }
    }

    private static RecursiveParserWrapper newWrapper(Parser parser, boolean catchEmbeddedExceptions) {
        return new RecursiveParserWrapper(parser,
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.IGNORE, -1),
                catchEmbeddedExceptions);
    }

    private static InputStream containerStream() {
        return new ByteArrayInputStream(CONTAINER.getBytes(StandardCharsets.UTF_8));
    }

    private static void assertZipBomb(Exception e) {
        Throwable t = e;
        while (t != null) {
            if (SECURE_SAX_EXCEPTION.equals(t.getClass().getName())) {
                assertTrue(t.getMessage(), t.getMessage().startsWith("Suspected zip bomb"));
                return;
            }
            t = t.getCause();
        }
        throw new AssertionError("expected a zip bomb detection, got: " + e);
    }

    private static void assertNoEmbeddedException(List<Metadata> metadataList) {
        for (Metadata m : metadataList) {
            assertNull(Arrays.toString(m.names()), m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION));
        }
    }

    private static String readFully(InputStream stream) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        int n;
        while ((n = stream.read(buffer)) != -1) {
            bos.write(buffer, 0, n);
        }
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    /**
     * Parser that turns a tiny input into a large amount of output.
     * The container document emits <code>containerChars</code> characters
     * and then hands out <code>numEmbedded</code> embedded documents, each
     * of which emits <code>embeddedChars</code> characters.
     */
    private static class BombParser extends AbstractParser {

        private static final long serialVersionUID = 1L;

        private final int containerChars;
        private final int numEmbedded;
        private final int embeddedChars;
        private boolean useEmbeddedDocumentExtractor = false;
        private SAXException embeddedException = null;
        private int embeddedParsed = 0;

        BombParser(int containerChars, int numEmbedded, int embeddedChars) {
            this.containerChars = containerChars;
            this.numEmbedded = numEmbedded;
            this.embeddedChars = embeddedChars;
        }

        public Set<MediaType> getSupportedTypes(ParseContext context) {
            return Collections.singleton(BOMB_TYPE);
        }

        public void parse(InputStream stream, ContentHandler handler,
                          Metadata metadata, ParseContext context)
                throws IOException, SAXException, TikaException {
            String content = readFully(stream);
            XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
            xhtml.startDocument();
            if (content.startsWith(CONTAINER)) {
                emit(xhtml, containerChars);
                for (int i = 0; i < numEmbedded; i++) {
                    Metadata embeddedMetadata = new Metadata();
                    embeddedMetadata.set(Metadata.RESOURCE_NAME_KEY, "entry-" + i);
                    InputStream embeddedStream =
                            new ByteArrayInputStream(EMBEDDED.getBytes(StandardCharsets.UTF_8));
                    if (useEmbeddedDocumentExtractor) {
                        EmbeddedDocumentExtractor extractor = context.get(
                                EmbeddedDocumentExtractor.class,
                                new ParsingEmbeddedDocumentExtractor(context));
                        extractor.parseEmbedded(embeddedStream, xhtml, embeddedMetadata, true);
                    } else {
                        context.get(Parser.class).parse(
                                embeddedStream, xhtml, embeddedMetadata, context);
                    }
                }
            } else {
                embeddedParsed++;
                if (embeddedException != null) {
                    throw embeddedException;
                }
                emit(xhtml, embeddedChars);
            }
            xhtml.endDocument();
        }

        private static void emit(XHTMLContentHandler xhtml, int chars) throws SAXException {
            char[] chunk = new char[1000];
            Arrays.fill(chunk, 'a');
            xhtml.startElement("p");
            int remaining = chars;
            while (remaining > 0) {
                int len = Math.min(remaining, chunk.length);
                xhtml.characters(chunk, 0, len);
                remaining -= len;
            }
            xhtml.endElement("p");
        }
    }

    private static class FixedDetector implements Detector {

        private static final long serialVersionUID = 1L;

        public MediaType detect(InputStream input, Metadata metadata) throws IOException {
            return BOMB_TYPE;
        }
    }

    private static class CloseCountingInputStream extends FilterInputStream {
        private int counter = 0;

        CloseCountingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public void close() throws IOException {
            in.close();
            counter++;
        }
    }
}
