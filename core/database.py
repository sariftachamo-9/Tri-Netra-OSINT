import datetime
import uuid
from typing import Optional, Dict, Any
from sqlalchemy import (
    create_engine, Column, String, Integer, Float, DateTime, 
    Text, ForeignKey, Boolean, JSON
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, scoped_session
from core.config import config

Base = declarative_base()

class Case(Base):
    __tablename__ = "cases"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(50), default="active")
    tags = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    investigations = relationship("Investigation", back_populates="case", cascade="all, delete-orphan")

class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    seed_value = Column(String(500), nullable=False)
    input_type = Column(String(100), nullable=False)
    status = Column(String(50), default="pending")  # pending, running, completed, failed
    progress = Column(Integer, default=0)
    risk_score = Column(Float, default=0.0)
    summary = Column(Text, nullable=True)
    tags = Column(JSON, default=list)
    modules_executed = Column(JSON, default=list)
    case_id = Column(String(36), ForeignKey("cases.id", ondelete="SET NULL"), nullable=True)
    
    start_time = Column(DateTime, default=datetime.datetime.utcnow)
    end_time = Column(DateTime, nullable=True)

    case = relationship("Case", back_populates="investigations")
    findings = relationship("Finding", back_populates="investigation", cascade="all, delete-orphan")
    entities = relationship("Entity", back_populates="investigation", cascade="all, delete-orphan")
    relationships = relationship("EntityRelationship", back_populates="investigation", cascade="all, delete-orphan")

class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    finding_type = Column(String(100), nullable=False)  # dns, breach, threat, social, etc.
    source = Column(String(100), nullable=False)
    raw_data = Column(JSON, nullable=False)
    confidence = Column(Float, default=1.0)
    severity = Column(String(20), default="info")  # info, low, medium, high, critical
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    investigation = relationship("Investigation", back_populates="findings")

class Entity(Base):
    __tablename__ = "entities"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    value = Column(String(500), nullable=False)
    type = Column(String(50), nullable=False)  # domain, ip, email, username, phone, wallet, hash, etc.
    risk_score = Column(Float, default=0.0)
    attributes = Column(JSON, default=dict)
    first_seen = Column(DateTime, default=datetime.datetime.utcnow)

    investigation = relationship("Investigation", back_populates="entities")

class EntityRelationship(Base):
    __tablename__ = "entity_relationships"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    investigation_id = Column(String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    source_entity_id = Column(String(36), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False)
    target_entity_id = Column(String(36), ForeignKey("entities.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(String(100), nullable=False)  # resolves_to, owns, mentioned_in, associated_with
    confidence = Column(Float, default=1.0)
    attributes = Column(JSON, default=dict)

    investigation = relationship("Investigation", back_populates="relationships")

class CacheEntry(Base):
    __tablename__ = "cache"

    key = Column(String(255), primary_key=True)
    value = Column(JSON, nullable=False)
    expires_at = Column(DateTime, nullable=False)

class Module(Base):
    __tablename__ = "modules"

    id = Column(String(100), primary_key=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    author = Column(String(100), default="Core")
    version = Column(String(50), default="1.0.0")
    enabled = Column(Boolean, default=True)
    supported_inputs = Column(JSON, default=list)

# Database Engine Setup
engine_db = create_engine(config.db.uri, echo=config.db.echo, connect_args={"check_same_thread": False} if "sqlite" in config.db.uri else {})
SessionFactory = sessionmaker(bind=engine_db, autoflush=False, autocommit=False)
ScopedSession = scoped_session(SessionFactory)

def init_db():
    Base.metadata.create_all(engine_db)

def get_session():
    return ScopedSession()
