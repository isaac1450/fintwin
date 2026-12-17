from sqlalchemy import create_engine, Column, String, Float, Boolean, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
from app.core.config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class CveRecord(Base):
    __tablename__ = "cves"

    cve_id = Column(String, primary_key=True, index=True)
    summary_en = Column(Text, nullable=True)
    summary_ko = Column(Text, nullable=True)       # AI 생성 한국어 요약
    analogy_ko = Column(Text, nullable=True)        # AI 생성 비유
    stages_json = Column(Text, nullable=True)       # AI 생성 단계 JSON
    cvss = Column(Float, nullable=True)
    epss = Column(Float, nullable=True)
    kev = Column(Boolean, default=False)
    published_date = Column(DateTime, nullable=True)
    nvd_url = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
